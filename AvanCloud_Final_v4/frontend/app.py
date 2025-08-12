
import streamlit as st, requests, os, json, jwt, plotly.express as px, pandas as pd
from datetime import datetime
st.set_page_config(page_title="AvanCloud Adaptive Firewall", layout="wide")
API_URL = os.getenv("API_URL","http://localhost:8000")

# styling sidebar width
st.markdown("""
<style>
[aria-expanded="true"] > .p-az {width:260px;}
.css-1d391kg {width:260px;}
.card {background: linear-gradient(90deg,#081226,#0b1220); padding:12px; border-radius:8px; color:#d6e3ff;}
.kpi {font-size:20px; font-weight:700;}
</style>
""", unsafe_allow_html=True)

st.sidebar.image("assets/logo.svg")
st.sidebar.markdown("**AvanCloud — Adaptive Firewall**")
st.sidebar.markdown("info@avannow.com")
if "token" not in st.session_state: st.session_state.update({"token":None,"role":None,"username":None})

def login(u,p):
    r = requests.post(f"{API_URL}/token", data={"username":u,"password":p})
    if r.status_code==200:
        t=r.json()['access_token']; st.session_state['token']=t
        try:
            payload=jwt.decode(t, options={"verify_signature":False}); st.session_state['role']=payload.get('role'); st.session_state['username']=payload.get('sub') or payload.get('username')
        except: st.session_state['role']='soc'
        return True
    else:
        st.error("Login failed"); return False

if not st.session_state['token']:
    st.sidebar.text_input("Username", key="u", value="admin")
    st.sidebar.text_input("Password", key="p", type="password", value="adminpass")
    if st.sidebar.button("Login"):
        if login(st.session_state['u'], st.session_state['p']): st.experimental_rerun()

role = st.session_state.get('role','soc')
if role=='admin':
    menu = st.sidebar.radio("Navigation", ["Welcome","Onboarding","Management","Policies","Monitoring","Reports","Settings"])
elif role=='manager':
    menu = st.sidebar.radio("Navigation", ["Welcome","Monitoring","Reports"])
else:
    menu = st.sidebar.radio("Navigation", ["Monitoring","Reports"])

st.markdown("<div style='display:flex; justify-content:space-between; align-items:center'><h2 style='color:#d6e3ff'>AvanCloud — Adaptive Firewall</h2><div style='color:#9fb0ff'>info@avannow.com</div></div>", unsafe_allow_html=True)
st.markdown("---")

if menu=="Welcome":
    st.subheader("Welcome to AvanCloud")
    st.markdown("A product-like prototype demonstrating adaptive rules, policy editor and multi-cloud connector samples.")

if menu=="Onboarding":
    st.subheader("Onboarding Wizard")
    with st.form("wiz"):
        org=st.text_input("Organization", "AvanCloud")
        name=st.text_input("Policy name","Default-Moderate")
        desc=st.text_area("Description","Default policy")
        n=st.number_input("Rules to include",1,20,3)
        if st.form_submit_button("Create & Save"):
            rules=[{"ip":f"192.0.2.{10+i}","action":"rate_limit","params":{"rps":50},"reason":"onboarding"} for i in range(n)]
            payload={"name":name,"description":desc,"policy_json":{"rules":rules}}
            headers={"Authorization":f"Bearer {st.session_state['token']}"} if st.session_state['token'] else {}
            r=requests.post(f"{API_URL}/api/policies", json=payload, headers=headers)
            if r.status_code in (200,201): st.success("Policy created"); st.experimental_rerun()
            else: st.error(r.text)

if menu=="Management":
    st.subheader("Management — Rules")
    headers={"Authorization":f"Bearer {st.session_state['token']}"} if st.session_state['token'] else {}
    if st.button("Refresh Rules"):
        r=requests.get(f"{API_URL}/api/rules", headers=headers)
        if r.status_code==200:
            df = pd.DataFrame(r.json())
            st.dataframe(df)
    with st.form("rulef"):
        ip=st.text_input("Target IP"); action=st.selectbox("Action",["block","rate_limit","allow","geo_block"]); params=st.text_area("Params JSON",'{"expire_min":60}'); reason=st.text_input("Reason","manual")
        if st.form_submit_button("Apply Rule"):
            try: p=json.loads(params)
            except: st.error("Invalid JSON"); p={}
            r=requests.post(f"{API_URL}/api/rules", json={"ip":ip,"action":action,"params":p,"reason":reason}, headers=headers)
            if r.status_code in (200,201): st.success("Applied"); st.experimental_rerun()
            else: st.error(r.text)

if menu=="Policies":
    st.subheader("Policies")
    headers={"Authorization":f"Bearer {st.session_state['token']}"} if st.session_state['token'] else {}
    col1,col2 = st.columns([2,1])
    with col1:
        if st.button("List Policies"):
            r=requests.get(f"{API_URL}/api/policies", headers=headers)
            if r.status_code==200: st.session_state['policies']=r.json()
        for p in st.session_state.get('policies', []):
            st.markdown(f"**{p['name']}** — {p['description']} — by {p['created_by']}")
            if st.button(f"Apply {p['id']}", key=f"ap{p['id']}"):
                r=requests.post(f"{API_URL}/api/policies/apply/{p['id']}", headers=headers)
                if r.status_code==200: st.success("Applied")
    with col2:
        st.subheader("Policy Editor (JSON)")
        pjson = st.text_area("Policy JSON", value='{\"rules\":[{\"ip\":\"203.0.113.5\",\"action\":\"block\",\"params\":{},\"reason\":\"policy\"}]}', height=260)
        if st.button("Validate & Save"):
            try:
                obj=json.loads(pjson)
                r=requests.post(f"{API_URL}/api/policies", json={'name':'Custom','description':'Saved from editor','policy_json':obj}, headers=headers)
                if r.status_code in (200,201): st.success("Policy saved"); st.experimental_rerun()
            except Exception as e:
                st.error("Invalid JSON: "+str(e))

if menu=="Monitoring":
    st.subheader("Monitoring — Traffic & Alerts")
    headers={"Authorization":f"Bearer {st.session_state['token']}"} if st.session_state['token'] else {}
    if st.button("Get recent flows"):
        r=requests.get(f"{API_URL}/api/flows/recent", headers=headers)
        if r.status_code==200:
            df = pd.DataFrame(r.json())
            if not df.empty:
                df['ts']=pd.to_datetime(df['ts'])
                fig = px.line(df.groupby(pd.Grouper(key='ts', freq='1T'))['packets'].sum().reset_index(), x='ts', y='packets', title='Packets per minute')
                st.plotly_chart(fig, use_container_width=True)
                st.dataframe(df.head(100))
    if st.button("Run Threshold Detection"):
        r=requests.post(f"{API_URL}/api/detect/threshold", headers=headers)
        st.write(r.json())
    if st.button("Run ML Detection"):
        r=requests.post(f"{API_URL}/api/detect/ml", headers=headers)
        st.write(r.json())
    if st.button("Get Alerts"):
        r=requests.get(f"{API_URL}/api/alerts", headers=headers)
        if r.status_code==200:
            st.dataframe(r.json())

if menu=="Reports":
    st.subheader("Reports"); st.write("Export via backend endpoints.")

if menu=="Settings":
    st.subheader("Settings & Connectors (samples)")
    st.markdown("Sample enforcement snippets for cloud providers (AWS, Azure, GCP, Cloudflare).")
    st.code("# AWS WAF sample: boto3 client and IPSet update\nimport boto3\nclient = boto3.client('wafv2')\n# update_ip_set(...)")
