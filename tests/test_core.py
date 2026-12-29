import unittest
import tempfile
from lifeatlas.core import Store, FIELDS

class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.s=Store(self.tmp.name+"/test.db")
        self.owner=self.s.auth(self.s.grant("owner",{"actions":["*"]})["token"])
    def tearDown(self):
        self.s.db.close()
        self.tmp.cleanup()
    def test_lifecycle(self):
        self.assertGreaterEqual(len(FIELDS),500)
        item={"field":"technology.device.model","label":"Laptop","value":"Example A","source":"synthetic:user"}
        first=self.s.batch(self.owner,[item],None)[0]
        self.assertTrue(self.s.batch(self.owner,[item],None)[0]["duplicate"])
        self.assertTrue(self.s.batch(self.owner,[{**item,"value":"Example B"}],None)[0]["conflicts"])
        self.s.review(self.owner,first["id"],"confirmed","owner")
        self.assertEqual(len(self.s.search(self.owner,{})),2)
    def test_scope(self):
        g=self.s.grant("reader",{"actions":["read"],"categories":["technology"],"purposes":["coding"]})
        a=self.s.auth(g["token"])
        with self.assertRaises(PermissionError): self.s.search(a,{"purpose":"other"})
        with self.assertRaises(PermissionError): self.s.batch(a,[{"field":"technology.device.model","label":"x","value":"x","source":"x"}],"coding")
