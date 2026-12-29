"""Run a synthetic acquisition and retrieval in an isolated temporary store."""
import tempfile
from .core import Store, dump
from .server import dispatch

def main():
    with tempfile.TemporaryDirectory() as tmp:
        s=Store(tmp+"/demo.db")
        owner=s.auth(s.grant("owner",{"actions":["*"]})["token"])
        grant=s.grant("demo agent",{"actions":["read","write"],"categories":["technology"],"purposes":["coding"]})
        agent=s.auth(grant["token"])
        result=dispatch(s,agent,"propose_facts",{"purpose":"coding","items":[{"field":"technology.device.model","label":"Synthetic laptop","value":"ExampleBook","source":"synthetic:demo"}]})
        s.review(owner,result[0]["id"],"confirmed","Synthetic owner review")
        print(dump(dispatch(s,s.auth(grant["token"]),"search_facts",{"purpose":"coding"})))
        s.db.close()
if __name__=="__main__": main()
