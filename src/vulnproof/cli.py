from __future__ import annotations
import argparse,json,sys
from pathlib import Path
MAX_BYTES=10_000_000

def load(path):
 raw=Path(path).read_bytes()
 if len(raw)>MAX_BYTES: raise ValueError(f"{path}: exceeds 10 MB")
 def pairs(items):
  d={}
  for k,v in items:
   if k in d: raise ValueError(f"duplicate JSON key: {k}")
   d[k]=v
  return d
 obj=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError(f"invalid number: {x}")))
 if not isinstance(obj,dict): raise ValueError(f"{path}: expected object")
 return obj

def evaluate(inventory,feed):
 assets,advisories=inventory.get("assets"),feed.get("advisories")
 if not isinstance(assets,list) or not isinstance(advisories,list): raise ValueError("assets and advisories must be arrays")
 out=[]
 for ai,a in enumerate(assets):
  if not isinstance(a,dict) or not isinstance(a.get("components"),list): raise ValueError(f"assets[{ai}].components must be an array")
  for ci,c in enumerate(a["components"]):
   if not isinstance(c,dict) or not all(isinstance(c.get(k),str) and c[k] for k in ("name","version","ecosystem")): raise ValueError(f"component {ai}:{ci} requires name/version/ecosystem")
   matches=[]
   for vi,v in enumerate(advisories):
    if not isinstance(v,dict) or not all(isinstance(v.get(k),str) and v[k] for k in ("id","package","ecosystem")) or not isinstance(v.get("affected_versions"),list): raise ValueError(f"advisories[{vi}] is malformed")
    if v["package"]==c["name"] and v["ecosystem"]==c["ecosystem"] and c["version"] in v["affected_versions"]: matches.append(v)
   for v in matches: out.append({"asset_id":a.get("asset_id","unknown"),"package":c["name"],"version":c["version"],"ecosystem":c["ecosystem"],"advisory_id":v["id"],"status":"potential_match","confidence":"limited_exact_version","evidence":{"match":"exact_version_string"},"limitations":["No version-range or vendor-backport evaluation.","No reachability or exploitability claim."]})
 return {"schema_version":"1.0","mode":"offline_only","network_activity":False,"results":sorted(out,key=lambda x:(x["asset_id"],x["package"],x["advisory_id"]))}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inventory",required=True);p.add_argument("--advisories",required=True);p.add_argument("--out");a=p.parse_args()
 try:
  s=json.dumps(evaluate(load(a.inventory),load(a.advisories)),indent=2,sort_keys=True)+"\\n"
  if a.out:Path(a.out).write_text(s,encoding="utf-8")
  else:print(s,end="")
  return 0
 except (OSError,ValueError,json.JSONDecodeError) as e:print(f"vuln-proof: refused: {e}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
