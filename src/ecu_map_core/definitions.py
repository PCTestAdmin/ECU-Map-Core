"""Independent read-only packed CSV/XDF/RomRaider definition subsets.

No scripts, external XML resources, firmware writes, or arbitrary equations.
Definition metadata is a source claim, never verified ECU function.
"""
import ast
import csv
from hashlib import sha256
import io
import math
import struct

_TYPES={"u8":"uint8","s8":"int8","u16":"uint16","s16":"int16",
        "u32":"uint32","s32":"int32","f32":"float32"}
_FORMAT={"uint8":"B","int8":"b","uint16":"H","int16":"h","uint32":"I",
         "int32":"i","float32":"f"}
_MAX_TEXT=32*1024*1024
_MAX_MAPS=10000
_MAX_CELLS=2_000_000


def affine(expression):
    """Return slope and intercept for a bounded arithmetic AST in X or x."""
    if not isinstance(expression,str) or not 1<=len(expression)<=256:
        raise ValueError("invalid equation length")
    try:
        tree=ast.parse(expression.strip(),mode="eval")
    except SyntaxError as exc:
        raise ValueError("invalid equation") from exc
    if sum(1 for _ in ast.walk(tree))>64:
        raise ValueError("complex equation")
    def visit(n):
        if isinstance(n,ast.Name) and n.id in ("X","x"):
            return 1.,0.
        if isinstance(n,ast.Constant) and type(n.value) in (float,int):
            return 0.,float(n.value)
        if isinstance(n,ast.UnaryOp) and isinstance(n.op,(ast.UAdd,ast.USub)):
            a,b=visit(n.operand)
            return (a,b) if isinstance(n.op,ast.UAdd) else (-a,-b)
        if isinstance(n,ast.BinOp):
            a,b=visit(n.left)
            c,d=visit(n.right)
            if isinstance(n.op,ast.Add): return a+c,b+d
            if isinstance(n.op,ast.Sub): return a-c,b-d
            if isinstance(n.op,ast.Mult) and (a==0 or c==0): return a*d+c*b,b*d
            if isinstance(n.op,ast.Div) and c==0 and d!=0: return a/d,b/d
        raise ValueError("unsupported or nonlinear equation")
    try:
        a,b=visit(tree.body)
    except (OverflowError,ZeroDivisionError) as exc:
        raise ValueError("invalid equation values") from exc
    if not all(map(math.isfinite,(a,b))):
        raise ValueError("nonfinite equation")
    return a,b


def _input(data,text):
    if not isinstance(data,bytes) or not isinstance(text,str):
        raise TypeError("immutable firmware bytes and definition text required")
    if not data or len(data)>128*1024*1024 or len(text)>_MAX_TEXT:
        raise ValueError("input limit exceeded")


def _xml(text):
    try:
        from defusedxml import ElementTree as ET
    except ImportError as exc:
        raise RuntimeError("Install ecu-map-core[definitions]") from exc
    return ET.fromstring(text,forbid_dtd=True,forbid_entities=True,forbid_external=True)


def _int(s,default=None,base=0):
    if s is None or s=="":
        if default is None: raise ValueError("required integer missing")
        return default
    return int(s,base)


def _size(rows,cols,kind):
    if not 1<=rows<=512 or not 1<=cols<=512 or kind not in _FORMAT:
        raise ValueError("unsupported dimension or datatype")
    return rows*cols*struct.calcsize(_FORMAT[kind])


def _record(data,name,offset,rows,cols,kind,endian,factor,bias,unit,source,order="ROW_DIR"):
    size=_size(rows,cols,kind)
    if not name or not 0<=offset<=len(data)-size or endian not in ("little","big") or order not in ("ROW_DIR","COLUMN_DIR"):
        raise ValueError("invalid record name, address or layout")
    if not all(map(math.isfinite,(factor,bias))):
        raise ValueError("nonfinite scaling")
    return {"name":name,"data_offset":offset,"shape":[rows,cols],"datatype":kind,
            "byte_order":"not_applicable" if _size(1,1,kind)==1 else endian,
            "storage_order":order,"packed":True,"end_offset":offset+size,
            "factor":factor,"offset":bias,"unit":unit or None,"source":source,
            "reviewed":False,"verified_function":False}


def _document(data,source,identity):
    return {"schema_version":1,"firmware_sha256":sha256(data).hexdigest(),
            "address_kind":"file_offset_bytes","source":source,
            "identity_status":identity,"candidates":[],"rejected":{},
            "truncated":False,"cells_budgeted":0}


def _add(result,row):
    n=math.prod(row["shape"])+sum(a["count"] for a in row.get("axes",{}).values() if a is not None)
    if len(result["candidates"])>=_MAX_MAPS or result["cells_budgeted"]+n>_MAX_CELLS:
        result["truncated"]=True
        return False
    result["candidates"].append(row)
    result["cells_budgeted"]+=n
    return True


def _reject(result,reason):
    result["rejected"][reason]=result["rejected"].get(reason,0)+1


def import_csv(data,text):
    """ECU Studio-style flat CSV. Identity is not proven by a CSV."""
    _input(data,text)
    result=_document(data,"csv","not_verified")
    reader=csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    if not {"name","offset","rows","cols"}.issubset(reader.fieldnames or ()) or len(set(reader.fieldnames))!=len(reader.fieldnames):
        raise ValueError("invalid CSV columns")
    for i,row in enumerate(reader):
        if i>=_MAX_MAPS:
            result["truncated"]=True
            break
        try:
            kind=_TYPES.get(row.get("dtype") or "u16",row.get("dtype"))
            r=_record(data,row["name"],_int(row["offset"]),int(row["rows"]),int(row["cols"]),
                      kind,row.get("endian") or "big",float(row.get("factor") or 1),
                      float(row.get("bias") or 0),row.get("unit"),"csv")
            r["function_hint"]=row.get("kind") or None
        except (ValueError,TypeError,OverflowError):
            _reject(result,"invalid_csv_record")
            continue
        if not _add(result,r): break
    return result


def _xdf_storage(node):
    emb=node.find("EMBEDDEDDATA")
    if emb is None: raise ValueError("missing embedded storage")
    bits=_int(emb.get("mmedelementsizebits"),8)
    flags=_int(emb.get("mmedtypeflags"),0)
    if bits not in (8,16,32) or flags<0 or flags&~7:
        raise ValueError("unsupported cell flags")
    if _int(emb.get("mmedmajorstridebits"),0) not in (0,bits) or _int(emb.get("mmedminorstridebits"),0)!=0:
        raise ValueError("unsupported strides")
    kind=("int" if flags&1 else "uint")+str(bits)
    order="COLUMN_DIR" if flags&4 else "ROW_DIR"
    endian="little" if flags&2 else "big"
    formula=node.find("MATH")
    a,b=affine(formula.get("equation","X") if formula is not None else "X")
    return emb,kind,endian,order,a,b


def _xdf_axis(data,node,n,base):
    if node is None or n<2:
        return None
    # A linked axis must not accidentally use a stale embedded address.
    if node.find("embedinfo") is not None or node.find("EMBEDINFO") is not None:
        return None
    try:
        emb,k,e,o,a,b=_xdf_storage(node)
        if _int(emb.get("mmedrowcount"),1)*_int(emb.get("mmedcolcount"),n)!=n:
            raise ValueError("axis count mismatch")
        r=_record(data,"axis",_int(emb.get("mmedaddress"))+base,1,n,k,e,a,b,
                  node.findtext("units"),"xdf",o)
        return dict(r,count=n)
    except (ValueError,TypeError,OverflowError):
        return None


def import_xdf(data,text):
    """Packed XML XDF subset: affine scaling, flat cells, direct axes."""
    _input(data,text)
    root=_xml(text)
    if root.tag!="XDFFORMAT": raise ValueError("not XML XDF")
    result=_document(data,"xdf","not_verified")
    header=root.find("XDFHEADER")
    base=0
    if header is not None:
        node=header.find("BASEOFFSET")
        if node is not None:
            sub=_int(node.get("subtract"),0)
            if sub not in (0,1): raise ValueError("invalid base subtraction flag")
            base=_int(node.get("offset"),0)*(-1 if sub else 1)
        elif header.findtext("baseoffset"):
            base=_int(header.findtext("baseoffset"))
    for i,entry in enumerate(root):
        if i>=_MAX_MAPS:
            result["truncated"]=True
            break
        if entry.tag not in ("XDFTABLE","XDFCONSTANT"): continue
        try:
            table=entry.tag=="XDFTABLE"
            axes={a.get("id"):a for a in entry.findall("XDFAXIS")}
            if len(axes)!=len(entry.findall("XDFAXIS")):
                raise ValueError("duplicate axis role")
            z=axes.get("z") if table else entry
            if z is None: raise ValueError("missing Z axis")
            emb,k,e,o,a,b=_xdf_storage(z)
            x,y=axes.get("x"),axes.get("y")
            cols=_int(emb.get("mmedcolcount"),_int(x.findtext("indexcount") if x is not None else None,1)) if table else 1
            rows=_int(emb.get("mmedrowcount"),_int(y.findtext("indexcount") if y is not None else None,1)) if table else 1
            r=_record(data,(entry.findtext("title") or "").strip(),_int(emb.get("mmedaddress"))+base,
                      rows,cols,k,e,a,b,z.findtext("units"),"xdf",o)
            r["axes"]={"x":_xdf_axis(data,x,cols,base),"y":_xdf_axis(data,y,rows,base)}
        except (ValueError,TypeError,OverflowError):
            _reject(result,"unsupported_or_invalid_xdf_record")
            continue
        if not _add(result,r): break
    return result


def _rr_numeric(data,node,name,rows,cols):
    kind=node.get("storagetype")
    if kind=="float": kind="float32"
    endian=node.get("endian")
    if endian not in ("little","big"): raise ValueError("missing endian")
    scale=node.find("scaling")
    if scale is None: raise ValueError("missing scaling")
    a,b=affine(scale.get("expression","x"))
    return _record(data,name,_int(node.get("storageaddress"),base=16),rows,cols,kind,
                   endian,a,b,scale.get("units"),"romraider")


def import_romraider(data,text):
    """Direct noninherited numeric ROM tables; exact internal ID and size."""
    _input(data,text)
    root=_xml(text)
    if root.tag!="roms": raise ValueError("not RomRaider XML")
    matches=[]
    ids=set()
    for rom in root.findall("rom"):
        ident=rom.findtext("romid/xmlid")
        if not ident or ident in ids: raise ValueError("missing or duplicate ROM ID")
        ids.add(ident)
        try:
            s=(rom.findtext("romid/filesize") or "").strip().lower()
            multiplier=1024 if s.endswith(("kb","kib")) else 1
            for suffix in ("kib","kb","bytes","b"):
                if s.endswith(suffix):
                    s=s[:-len(suffix)].strip()
                    break
            expected=(rom.findtext("romid/internalidstring") or "").encode("ascii")
            at=_int(rom.findtext("romid/internalidaddress"),base=16)
            if expected and int(s)*multiplier==len(data) and 0<=at<=len(data)-len(expected) and data[at:at+len(expected)]==expected:
                matches.append(rom)
        except (ValueError,UnicodeError,TypeError): continue
    if len(matches)!=1: raise ValueError("ROM identity missing or ambiguous")
    rom=matches[0]
    if rom.get("base") or rom.findall("include") or root.findall("include"):
        raise ValueError("inheritance or includes not supported")
    result=_document(data,"romraider","internal_id_and_size_match")
    names=set()
    for i,node in enumerate(rom.findall("table")):
        if i>=_MAX_MAPS:
            result["truncated"]=True
            break
        name=node.get("name")
        if not name or name in names: raise ValueError("missing or duplicate table name")
        names.add(name)
        try:
            if node.get("type") not in ("2D","3D"):
                raise ValueError("unsupported table type")
            rows,cols=_int(node.get("sizey"),1),_int(node.get("sizex"),1)
            row=_rr_numeric(data,node,name,rows,cols)
            row["axes"]={}
            for role,n in (("X",cols),("Y",rows)):
                axes=[a for a in node.findall("table") if a.get("type") in (role+" Axis","Static "+role+" Axis")]
                if len(axes)>1: raise ValueError("ambiguous axis")
                if not axes:
                    if n>1: raise ValueError("missing axis")
                    row["axes"][role.lower()]=None
                    continue
                a=axes[0]
                if a.get("type").startswith("Static"):
                    vals=[float(d.text) for d in a.findall("data")]
                    if len(vals)!=n or not all(map(math.isfinite,vals)): raise ValueError("invalid static axis")
                    scaling=a.find("scaling")
                    ar={"count":n,"data_offset":None,"values":vals,
                        "unit":scaling.get("units") if scaling is not None else None}
                else:
                    ar=dict(_rr_numeric(data,a,a.get("name") or role,1,n),count=n)
                row["axes"][role.lower()]=ar
        except (ValueError,TypeError,OverflowError):
            _reject(result,"unsupported_or_invalid_romraider_record")
            continue
        if not _add(result,row): break
    return result


def decode_definition(data,document,row):
    """Decode a selected packed record as raw and affine physical rows.

    Digest binds it to the import image, not to correctness of source metadata.
    """
    if document.get("firmware_sha256")!=sha256(data).hexdigest() or document.get("address_kind")!="file_offset_bytes":
        raise ValueError("definition image mismatch")
    rows,cols=row["shape"]
    size=_size(rows,cols,row["datatype"])
    at=row["data_offset"]
    if not 0<=at<=len(data)-size or row.get("packed") is not True:
        raise ValueError("invalid packed bounds")
    order=row["storage_order"]
    endian=row["byte_order"]
    if order not in ("ROW_DIR","COLUMN_DIR") or endian not in ("little","big","not_applicable") or (endian=="not_applicable")!=(_size(1,1,row["datatype"])==1):
        raise ValueError("invalid layout")
    vals=struct.unpack_from((">" if endian=="big" else "<")+str(rows*cols)+_FORMAT[row["datatype"]],data,at)
    raw=[[vals[r*cols+c if order=="ROW_DIR" else c*rows+r] for c in range(cols)] for r in range(rows)]
    physical=[[v*row["factor"]+row["offset"] for v in line] for line in raw]
    if not all(math.isfinite(v) for matrix in (raw,physical) for line in matrix for v in line):
        raise ValueError("nonfinite map values")
    return {"raw":raw,"physical":physical,"unit":row["unit"],"verified_function":False}
