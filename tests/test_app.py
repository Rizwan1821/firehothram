import os,tempfile,unittest
from werkzeug.security import generate_password_hash
tmp=tempfile.TemporaryDirectory()
os.environ.update(FH_DB=tmp.name+"/test.sqlite3",FH_SECRET="test-only-secret",FH_PASSWORD_HASH=generate_password_hash("test-only-password"))
from app import app
class Flow(unittest.TestCase):
    def test_flow(self):
        c=app.test_client()
        self.assertEqual(c.get("/api/overview").status_code,401)
        c.get("/")
        with c.session_transaction() as s: csrf=s["csrf"]
        self.assertEqual(c.post("/api/login",json={"password":"test-only-password"},headers={"X-CSRF":csrf}).status_code,200)
        with c.session_transaction() as s: csrf=s["csrf"]
        h={"X-CSRF":csrf}
        self.assertEqual(c.post("/api/traps",json={"name":"test"}).status_code,403)
        tid=c.post("/api/traps",json={"name":"test"},headers=h).json["id"]
        self.assertEqual(c.get("/trap/"+tid).status_code,404)
        e=c.get("/api/overview").json["events"][0]
        self.assertEqual(e["kind"],"decoy_access")
        self.assertTrue(c.get("/api/report").json["events"][0]["integrity_ok"])
        self.assertEqual(c.post("/api/events/"+str(e["id"])+"/review",json={},headers=h).status_code,200)
        self.assertEqual(c.post("/api/logout",json={},headers=h).status_code,200)
        self.assertEqual(c.get("/api/overview").status_code,401)
if __name__=="__main__": unittest.main()
