import os
from pathlib import Path
for line in Path(".env").read_text().splitlines():
    key,value=line.split("=",1)
    if key in {"FH_SECRET","FH_PASSWORD_HASH"}: os.environ[key]=value
from app import app
app.run(host="127.0.0.1",port=8000,debug=False)
