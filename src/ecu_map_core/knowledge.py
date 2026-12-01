"""Private, explicitly reviewed, local SQLite calibration knowledge store."""
from collections import Counter,defaultdict
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import sqlite3

import numpy as np
from .context_namer import build_naming_context,_key,_axis_key,_vector,fit_context_namer
from .function_namer import function_features,fit_function_namer
from .semantic import fingerprint

_APPLICATION_ID=0x4543554B
_SCHEMA_VERSION=1
_MAX_ROWS=100000
_MAX_CELLS=10000000
_SCHEMA="""
CREATE TABLE images(
    digest TEXT PRIMARY KEY NOT NULL,
    lineage TEXT NOT NULL
);
CREATE TABLE observations(
    id INTEGER PRIMARY KEY,
    digest TEXT NOT NULL REFERENCES images(digest),
    profile TEXT NOT NULL,
    typed_key TEXT NOT NULL,
    name TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    reference_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    example_json TEXT NOT NULL,
    axes_json TEXT NOT NULL,
    context_json TEXT NOT NULL,
    cells INTEGER NOT NULL CHECK(cells>0),
    revoked_reason TEXT,
    UNIQUE(digest,profile,typed_key)
);
CREATE INDEX observations_fingerprint ON observations(profile,fingerprint);
CREATE INDEX observations_profile ON observations(profile,id);
"""


def _json(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)


def _text(value,field,maxlen=256):
    if not isinstance(value,str) or not value.strip() or len(value)>maxlen or "\x00" in value:
        raise ValueError("invalid "+field)
    return value


def _canonical(example):
    """Logical row-major identity, independent of physical storage order."""
    axes=example["axes"]
    if len(axes) not in (1,2) or any(not 2<=len(a)<=1024 for a in axes):
        raise ValueError("unsupported axes")
    nx=len(axes[0]);ny=len(axes[1]) if len(axes)==2 else 1
    if not 4<=nx*ny<=4096 or len(example["values"])!=nx*ny:
        raise ValueError("unsupported payload size")
    function_features(example)
    values=np.asarray(example["values"],dtype=float).reshape((ny,nx),order="C" if example["storage_order"]=="ROW_DIR" else "F")
    def numeric(v):
        # Normalize signed zero in the logical identity.
        return 0. if float(v)==0 else float(v)
    return dict(datatype=example["datatype"],storage_order="ROW_DIR",
                axes=[[numeric(v) for v in axis] for axis in axes],
                values=[numeric(v) for v in values.ravel(order="C")])


class KnowledgeBase:
    """A trusted local database, never a firmware writer or online service.

    Create only with explicit create=True. Existing foreign databases are
    refused, never initialized in place. Use as a context manager.
    """
    def __init__(self,path,*,create=False):
        if type(create) is not bool:raise ValueError("invalid create option")
        self.path=Path(path).expanduser().resolve()
        new=False
        if not self.path.exists():
            if not create:raise FileNotFoundError(self.path)
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            os.close(fd);new=True
        if not self.path.is_file():raise ValueError("database must be a regular file")
        self._db=sqlite3.connect(self.path,timeout=10)
        try:
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA trusted_schema=OFF")
            if new:
                self._db.executescript("BEGIN IMMEDIATE;\n"+_SCHEMA+
                    "\nPRAGMA application_id="+str(_APPLICATION_ID)+";\nPRAGMA user_version=1;\nCOMMIT;")
            app=self._db.execute("PRAGMA application_id").fetchone()[0]
            version=self._db.execute("PRAGMA user_version").fetchone()[0]
            if (app,version)!=(_APPLICATION_ID,_SCHEMA_VERSION):
                raise ValueError("not a supported ECU knowledge database")
        except Exception:
            self._db.close();raise

    def close(self):
        self._db.close()

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()

    def ingest_reviewed(self,segments,result,definitions,*,group,profile,reviewer,reference_id,
                        code=None,max_candidates=10000,max_cells=_MAX_CELLS):
        """Rebuild the blind graph from mapped bytes and join reviewed labels.

        A profile identifies the caller's discovery/context configuration.
        A source digest cannot acquire a second lineage. An existing typed
        observation cannot be silently edited or reactivated.
        """
        for v,f in ((group,"lineage"),(profile,"profile"),(reviewer,"reviewer"),(reference_id,"reference identifier")):_text(v,f)
        graph=build_naming_context(segments,result,code=code,max_candidates=max_candidates,max_cells=max_cells)
        digest=graph["image_sha256"]
        if definitions.get("address_kind")!="mapped_addresses" or definitions.get("image_sha256")!=digest:
            raise ValueError("reference image mismatch")
        refs=definitions.get("candidates")
        if not isinstance(refs,list) or len(refs)>_MAX_ROWS:raise ValueError("reference row budget")
        truth=defaultdict(set);unreviewed=set()
        for r in refs:
            k=_key(r)
            if r.get("reviewed") is not True:
                unreviewed.add(k);continue
            if r.get("packed") is not True:raise ValueError("reviewed packed layout required")
            name=_text(r.get("name"),"reviewed name")
            axes=tuple(_axis_key(x) for x in r["axes"])
            truth[k].add((axes,r["storage_order"],name))
        skipped=Counter();pending=[]
        for r in graph["rows"]:
            k=_key(r);matches=truth.get(k,set())
            if r["context"] is None:skipped["unscored_context"]+=1;continue
            if k in unreviewed or len(matches)!=1:
                skipped["missing_unreviewed_or_conflicting_reference"]+=1;continue
            axes,order,name=next(iter(matches))
            if axes!=tuple(_axis_key(x) for x in r["axes"]) or order!=r["example"]["storage_order"]:
                skipped["layout_mismatch"]+=1;continue
            e=_canonical(r["example"]);c=list(r["context"])
            _vector(dict(example=e,context=c))
            pending.append((_json(k),name,reviewer,reference_id,fingerprint(e),
                            _json(e),_json(r["axes"]),_json(c),len(e["values"])+sum(map(len,e["axes"]))))
        inserted=duplicate=0
        # A conflicting observation rolls back the entire import, not only
        # that row. No SQL statements use interpolated user input.
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            existing=self._db.execute("SELECT lineage FROM images WHERE digest=?",(digest,)).fetchone()
            if existing is not None and existing[0]!=group:raise ValueError("image lineage conflict")
            if pending:
                self._db.execute("INSERT OR IGNORE INTO images VALUES (?,?)",(digest,group))
            for key,*payload in pending:
                old=self._db.execute("""SELECT name,reviewer,reference_id,fingerprint,example_json,
                    axes_json,context_json,cells,revoked_reason FROM observations
                    WHERE digest=? AND profile=? AND typed_key=?""",(digest,profile,key)).fetchone()
                if old is not None:
                    if old[-1] is not None or tuple(payload)!=old[:-1]:
                        raise ValueError("existing observation conflict or revoked")
                    duplicate+=1;continue
                self._db.execute("""INSERT INTO observations(digest,profile,typed_key,name,reviewer,
                    reference_id,fingerprint,example_json,axes_json,context_json,cells)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""",(digest,profile,key,*payload))
                inserted+=1
        return dict(image_sha256=digest,profile=profile,inserted=inserted,duplicates=duplicate,
                    skipped=dict(skipped),verified_function=False)

    def revoke(self,observation_id,*,reason):
        """Explicitly remove a reviewed observation from active knowledge."""
        if type(observation_id) is not int or observation_id<=0:raise ValueError("invalid observation id")
        _text(reason,"revocation reason",1024)
        with self._db:
            cursor=self._db.execute("UPDATE observations SET revoked_reason=? WHERE id=? AND revoked_reason IS NULL",
                                    (reason,observation_id))
            if cursor.rowcount!=1:raise ValueError("active observation not found")

    def observations(self,*,profile,include_revoked=False,limit=1000,after_id=0):
        """Paginated provenance metadata (no decoded values or model weights)."""
        _text(profile,"profile")
        if type(include_revoked) is not bool or type(limit) is not int or not 1<=limit<=10000 or type(after_id) is not int or after_id<0:
            raise ValueError("invalid observation page")
        rows=self._db.execute("""SELECT o.id,o.digest,i.lineage,o.typed_key,o.name,o.reviewer,
            o.reference_id,o.fingerprint,o.revoked_reason FROM observations o JOIN images i ON i.digest=o.digest
            WHERE o.profile=? AND o.id>? AND (? OR o.revoked_reason IS NULL) ORDER BY o.id LIMIT ?""",
            (profile,after_id,int(include_revoked),limit+1)).fetchall()
        out=[dict(id=r[0],image_sha256=r[1],group=r[2],typed_key=json.loads(r[3]),name=r[4],
                  reviewer=r[5],reference_id=r[6],fingerprint=r[7],revoked_reason=r[8]) for r in rows[:limit]]
        return dict(rows=out,next_after_id=out[-1]["id"] if len(rows)>limit else None)

    def stats(self,*,profile):
        _text(profile,"profile")
        row=self._db.execute("""SELECT count(*),count(DISTINCT o.digest),count(DISTINCT i.lineage),
            count(DISTINCT o.fingerprint),count(DISTINCT o.name)
            FROM observations o JOIN images i ON i.digest=o.digest
            WHERE o.profile=? AND o.revoked_reason IS NULL""",(profile,)).fetchone()
        conflicts=self._db.execute("""SELECT count(*) FROM (SELECT fingerprint FROM observations
            WHERE profile=? AND revoked_reason IS NULL GROUP BY fingerprint HAVING count(DISTINCT name)>1)""",(profile,)).fetchone()[0]
        revoked=self._db.execute("SELECT count(*) FROM observations WHERE profile=? AND revoked_reason IS NOT NULL",(profile,)).fetchone()[0]
        return dict(zip(("active_observations","images","groups","unique_surfaces","names"),row),
                    conflicting_surfaces=conflicts,revoked=revoked)

    def identify(self,example,*,profile,group=None):
        """Exact logical surface lookup. Name only with caller-attested lineage."""
        _text(profile,"profile")
        if group is not None:_text(group,"lineage")
        key=fingerprint(_canonical(example))
        rows=self._db.execute("""SELECT DISTINCT o.name,i.lineage FROM observations o
            JOIN images i ON i.digest=o.digest WHERE o.profile=? AND o.fingerprint=?
            AND o.revoked_reason IS NULL""",(profile,key)).fetchall()
        names=sorted({n for n,_ in rows})
        accepted=len(names)==1 and group is not None and any(g==group for _,g in rows)
        return dict(name_hypothesis=names[0] if accepted else None,name_alternatives=names,
                    status="same_lineage_exact_hypothesis" if accepted else "conflicting_names" if len(names)>1 else "unattested_lineage" if names else "unknown",
                    group_count=len({g for _,g in rows}),fingerprint=key,verified_function=False)

    def _training_rows(self,profile,*,exclude_groups=(),only_groups=None,max_rows=10000,max_cells=_MAX_CELLS):
        _text(profile,"profile")
        if type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS or type(max_cells) is not int or not 1<=max_cells<=100000000:
            raise ValueError("invalid training budget")
        exclude=set(exclude_groups);only=None if only_groups is None else set(only_groups)
        for g in exclude|(only or set()):_text(g,"lineage")
        rows=[];cells=0
        for id,digest,group,name,key,e,c,n in self._db.execute("""SELECT o.id,o.digest,i.lineage,o.name,
            o.fingerprint,o.example_json,o.context_json,o.cells FROM observations o JOIN images i ON i.digest=o.digest
            WHERE o.profile=? AND o.revoked_reason IS NULL ORDER BY o.id""",(profile,)):
            if group in exclude or only is not None and group not in only:continue
            cells+=n
            if len(rows)>=max_rows or cells>max_cells:raise ValueError("training budget exceeded")
            example=json.loads(e);context=json.loads(c)
            if fingerprint(_canonical(example))!=key:raise ValueError("stored fingerprint mismatch")
            row=dict(id=id,image_sha256=digest,group=group,name=name,example=example,context=context,
                     reviewed=True,fingerprint=key)
            _vector(row);rows.append(row)
        # Exact conflicting surfaces are excluded even when their contexts
        # differ. Identical surfaces count only once, conservatively.
        by=defaultdict(list)
        for r in rows:by[r["fingerprint"]].append(r)
        unique=[v[0] for v in by.values() if len({r["name"] for r in v})==1]
        return unique,dict(active_rows=len(rows),unique_rows=len(unique),
                           conflicting_surfaces=sum(len({r["name"] for r in v})>1 for v in by.values()),
                           duplicate_rows=sum(len(v)-1 for v in by.values() if len({r["name"] for r in v})==1))

    def train_models(self,*,profile,exclude_groups=(),min_groups=2,min_examples=4,
                     max_rows=10000,max_cells=_MAX_CELLS):
        """Train matching-vocabulary surface/context models from stored rows."""
        rows,audit=self._training_rows(profile,exclude_groups=exclude_groups,max_rows=max_rows,max_cells=max_cells)
        # Each classifier also applies its own feature-vector deduplication.
        # Intersect supported vocabularies and refit rather than invent names.
        while True:
            surface=fit_function_namer(rows,min_groups=min_groups,min_examples=min_examples)
            context=fit_context_namer(rows,min_groups=min_groups,min_examples=min_examples)
            common=set(surface["names"])&set(context["names"])
            if len(common)<2:raise ValueError("insufficient common supported names")
            filtered=[r for r in rows if r["name"] in common]
            if len(filtered)==len(rows) and set(surface["names"])==set(context["names"]):break
            if len(filtered)==len(rows):raise ValueError("incompatible model vocabulary")
            rows=filtered
        snapshot=sha256(_json([(r["id"],r["image_sha256"],r["fingerprint"],r["group"],r["name"],r["context"]) for r in rows]).encode()).hexdigest()
        return dict(schema_version=1,backend="knowledge_model_bundle",profile=profile,
                    snapshot_sha256=snapshot,training_rows=len(rows),training_groups=sorted({r["group"] for r in rows}),
                    audit=audit,surface_model=surface,context_model=context,verified_function=False)
