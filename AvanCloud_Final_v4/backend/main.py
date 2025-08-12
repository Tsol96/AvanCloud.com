
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import sqlite3, json, hashlib, os
from datetime import datetime, timedelta
import jwt
import pandas as pd
from sklearn.ensemble import IsolationForest

DB = os.getenv("DB_PATH", "avanc_v4.db")
SECRET = os.getenv("JWT_SECRET", "change_me")
ACCESS_MINUTES = int(os.getenv("ACCESS_MINUTES", "240"))

def init_db():
    conn = sqlite3.connect(DB, check_same_thread=False)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, hashed_password TEXT, role TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, ts TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER, protocol TEXT, packets INTEGER, bytes INTEGER, duration INTEGER, country TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, ts TEXT, type TEXT, src_ip TEXT, dst_port INTEGER, severity TEXT, meta TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, ip TEXT, action TEXT, params TEXT, reason TEXT, applied_at TEXT, applied_by TEXT, active INTEGER DEFAULT 1)""")
    c.execute("""CREATE TABLE IF NOT EXISTS policies (id INTEGER PRIMARY KEY, name TEXT, description TEXT, policy_json TEXT, created_by TEXT, created_at TEXT)""")
    conn.commit()
    return conn

conn = init_db()

def hash_pw(p): return hashlib.sha256(p.encode()).hexdigest()

def ensure_admin():
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM users WHERE username='admin'")
    if c.fetchone()[0]==0:
        c.execute("INSERT INTO users (username,hashed_password,role) VALUES (?,?,?)", ('admin', hash_pw('adminpass'), 'admin'))
        conn.commit()
ensure_admin()

oauth2 = OAuth2PasswordBearer(tokenUrl='/token')
app = FastAPI(title='AvanCloud Adaptive Firewall Backend v4')

def create_token(data, minutes=ACCESS_MINUTES):
    to_encode = data.copy()
    to_encode.update({'exp': (datetime.utcnow()+timedelta(minutes=minutes)).isoformat(), 'iat': datetime.utcnow().isoformat()})
    encoded = jwt.encode(to_encode, SECRET, algorithm='HS256')
    return encoded

def get_user(u):
    c=conn.cursor(); c.execute("SELECT id,username,hashed_password,role FROM users WHERE username=?", (u,))
    r=c.fetchone()
    return None if not r else {'id':r[0],'username':r[1],'hashed_password':r[2],'role':r[3]}

def auth_user(username, password):
    user=get_user(username)
    if not user: return False
    if user['hashed_password']!=hash_pw(password): return False
    return user

async def current_user(token: str = Depends(oauth2)):
    try:
        payload = jwt.decode(token, SECRET, algorithms=['HS256'])
        username = payload.get('sub') or payload.get('username')
        if not username: raise Exception()
    except Exception:
        raise HTTPException(status_code=401, detail='Invalid token')
    u = get_user(username)
    if not u: raise HTTPException(status_code=401, detail='User not found')
    return u

@app.post('/token')
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = auth_user(form_data.username, form_data.password)
    if not user: raise HTTPException(status_code=400, detail='Incorrect credentials')
    token = create_token({'sub':user['username'],'role':user['role']})
    return {'access_token': token, 'token_type': 'bearer'}

class Flow(BaseModel):
    src_ip: str; dst_ip: str; dst_port: int; protocol: str; packets: int; bytes: int; duration: int; country: Optional[str]='NL'

@app.post('/api/flows')
async def ingest(flow: Flow, user=Depends(current_user)):
    c=conn.cursor()
    c.execute("INSERT INTO flows (ts,src_ip,dst_ip,dst_port,protocol,packets,bytes,duration,country) VALUES (?,?,?,?,?,?,?,?,?)",
              (datetime.utcnow().isoformat(), flow.src_ip, flow.dst_ip, flow.dst_port, flow.protocol, flow.packets, flow.bytes, flow.duration, flow.country))
    conn.commit()
    return {'status':'ok'}

@app.get('/api/flows/recent')
async def recent_flows(limit: int = 500, user=Depends(current_user)):
    c=conn.cursor()
    c.execute("SELECT id,ts,src_ip,dst_ip,dst_port,protocol,packets,bytes,duration,country FROM flows ORDER BY id DESC LIMIT ?", (limit,))
    rows=c.fetchall()
    cols=['id','ts','src_ip','dst_ip','dst_port','protocol','packets','bytes','duration','country']
    out=[dict(zip(cols,row)) for row in rows]
    return out

@app.post('/api/policies')
async def create_policy(body: dict, user=Depends(current_user)):
    if user['role']!='admin': raise HTTPException(status_code=403)
    c=conn.cursor()
    c.execute("INSERT INTO policies (name,description,policy_json,created_by,created_at) VALUES (?,?,?,?,?)",
              (body.get('name'), body.get('description',''), json.dumps(body.get('policy_json',{})), user['username'], datetime.utcnow().isoformat()))
    conn.commit()
    return {'status':'created'}

@app.get('/api/policies')
async def list_policies(user=Depends(current_user)):
    c=conn.cursor(); c.execute("SELECT id,name,description,policy_json,created_by,created_at FROM policies ORDER BY id DESC"); rows=c.fetchall()
    out=[]
    for r in rows:
        out.append({'id':r[0],'name':r[1],'description':r[2],'policy_json': json.loads(r[3]) if r[3] else {}, 'created_by':r[4],'created_at':r[5]})
    return out

@app.post('/api/policies/apply/{pid}')
async def apply_policy(pid: int, user=Depends(current_user)):
    if user['role']!='admin': raise HTTPException(status_code=403)
    c=conn.cursor(); c.execute("SELECT policy_json FROM policies WHERE id=?", (pid,)); r=c.fetchone()
    if not r: raise HTTPException(status_code=404)
    policy = json.loads(r[0])
    applied=0
    for rule in policy.get('rules', []):
        c.execute("INSERT INTO rules (ip,action,params,reason,applied_at,applied_by) VALUES (?,?,?,?,?,?)",
                  (rule.get('ip'), rule.get('action'), json.dumps(rule.get('params',{})), rule.get('reason','policy'), datetime.utcnow().isoformat(), user['username']))
        applied +=1
    conn.commit()
    return {'applied': applied}

@app.get('/api/rules')
async def list_rules(user=Depends(current_user)):
    c=conn.cursor(); c.execute("SELECT id,ip,action,params,reason,applied_at,applied_by,active FROM rules ORDER BY id DESC"); rows=c.fetchall()
    out=[{'id':r[0],'ip':r[1],'action':r[2],'params': json.loads(r[3]) if r[3] else {}, 'reason':r[4],'applied_at':r[5],'applied_by':r[6],'active':bool(r[7])} for r in rows]
    return out

@app.post('/api/rules')
async def create_rule(body: dict, user=Depends(current_user)):
    if user['role']!='admin': raise HTTPException(status_code=403)
    c=conn.cursor(); c.execute("INSERT INTO rules (ip,action,params,reason,applied_at,applied_by) VALUES (?,?,?,?,?,?)",
                  (body.get('ip'), body.get('action'), json.dumps(body.get('params',{})), body.get('reason','manual'), datetime.utcnow().isoformat(), user['username']))
    conn.commit()
    return {'status':'created'}

@app.post('/api/rules/{rid}/deactivate')
async def deactivate_rule(rid: int, user=Depends(current_user)):
    if user['role']!='admin': raise HTTPException(status_code=403)
    c=conn.cursor(); c.execute("UPDATE rules SET active=0 WHERE id=?", (rid,)); conn.commit()
    return {'status':'deactivated'}

@app.get('/api/alerts')
async def get_alerts(user=Depends(current_user)):
    c=conn.cursor(); c.execute("SELECT id,ts,type,src_ip,dst_port,severity,meta FROM alerts ORDER BY id DESC LIMIT 500"); rows=c.fetchall()
    out=[{'id':r[0],'ts':r[1],'type':r[2],'src_ip':r[3],'dst_port':r[4],'severity':r[5],'meta':r[6]} for r in rows]
    return out

@app.post('/api/detect/threshold')
async def detect_threshold(min_flow: int=20000, user=Depends(current_user)):
    if user['role'] not in ['admin','soc']: raise HTTPException(status_code=403)
    c=conn.cursor(); c.execute("SELECT packets,bytes,src_ip,dst_port FROM flows ORDER BY id DESC LIMIT 2000"); rows=c.fetchall()
    alerts=[]
    for r in rows:
        flow=r[0]*r[1]
        if flow>min_flow:
            alerts.append({'ts':datetime.utcnow().isoformat(),'type':'LargeFlow','src_ip':r[2],'dst_port':r[3],'severity':'high','meta':json.dumps({'flow':flow})})
    for a in alerts:
        c.execute("INSERT INTO alerts (ts,type,src_ip,dst_port,severity,meta) VALUES (?,?,?,?,?,?)", (a['ts'],a['type'],a['src_ip'],a['dst_port'],a['severity'],a['meta']))
    conn.commit()
    return {'detected': len(alerts)}

@app.post('/api/detect/ml')
async def detect_ml(user=Depends(current_user)):
    if user['role'] not in ['admin','soc']: raise HTTPException(status_code=403)
    df = pd.read_sql_query("SELECT packets,bytes,duration,src_ip,dst_port FROM flows ORDER BY id DESC LIMIT 2000", conn)
    alerts=[]
    if len(df)>30:
        X = df[['packets','bytes','duration']].fillna(0)
        clf = IsolationForest(n_estimators=100, contamination=0.02, random_state=42)
        preds = clf.fit_predict(X)
        df['anomaly']=preds
        for _,row in df[df['anomaly']==-1].iterrows():
            alerts.append({'ts':datetime.utcnow().isoformat(),'type':'MLAnomaly','src_ip':row['src_ip'],'dst_port':int(row['dst_port']),'severity':'high','meta':json.dumps({'packets':int(row['packets']),'bytes':int(row['bytes'])})})
    for a in alerts:
        c=conn.cursor(); c.execute("INSERT INTO alerts (ts,type,src_ip,dst_port,severity,meta) VALUES (?,?,?,?,?,?)",(a['ts'],a['type'],a['src_ip'],a['dst_port'],a['severity'],a['meta']))
    conn.commit()
    return {'detected': len(alerts)}

@app.post('/api/enforce/apply/{rid}')
async def apply_rule(rid: int, user=Depends(current_user)):
    if user['role']!='admin': raise HTTPException(status_code=403)
    c=conn.cursor(); c.execute("SELECT id,ip,action,params FROM rules WHERE id=?", (rid,)); r=c.fetchone()
    if not r: raise HTTPException(status_code=404)
    snippets = {
        "aws": "boto3.client('wafv2').update_ip_set(...) # sample",
        "azure": "azure.mgmt.network sample code to update firewall",
        "gcp": "google cloud armor sample code",
        "cloudflare": "requests to Cloudflare API sample"
    }
    c.execute("UPDATE rules SET applied_at=? WHERE id=?", (datetime.utcnow().isoformat(), rid))
    conn.commit()
    return {"status":"applied_mock","snippets":snippets}

@app.get('/health')
async def health(): return {'status':'ok'}
