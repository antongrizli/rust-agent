import os
import sys
from verify import assert_http, load
app=sys.argv[1]
spans,_=load(app)
for s in spans: print(s["kind"],s["name"],s["status"],s.get("parent_span_id"))
srv,cli=assert_http(spans,"/run")
assert not cli.get("parent_span_id")
children=[s for s in spans if s.get("parent_span_id")==srv["span_id"]]
assert len(spans)==len(children)+2 and all(s["trace_id"]==srv["trace_id"] for s in children),spans
assert len(set(s["span_id"] for s in spans))==len(spans)
if app=="mqtt-app":
    assert sorted((s["kind"],s["attributes"]["messaging.mqtt.qos"],s["attributes"]["messaging.mqtt.version"]) for s in children)==[(k,q,v) for k in ("CONSUMER","PRODUCER") for q in (0,1,2) for v in ("3.1.1","5")],children
    for s in children:
        a=s["attributes"]
        assert a["messaging.system"]=="mqtt" and a["messaging.destination.name"]=="orders/events"
        assert a["messaging.message.body.size"]==14 and s["status"]!="ERROR"
elif os.getenv("MARS")=="1":
    assert all(s["attributes"].get("tls.established") is True for s in children)
    assert sorted((s["attributes"]["db.mssql.mars.session_id"],s["name"],s["status"]) for s in children)==[("0","SELECT","UNSET"),("1","SELECT","ERROR")]
else:
    assert [(s["name"],s["status"]) for s in children]==[("SELECT","UNSET"),("RPC","UNSET"),("SELECT","ERROR")],children
    assert all(s["kind"]=="CLIENT" and s["attributes"]["db.system"]=="mssql" for s in children)
    assert all(bool(s["attributes"].get("tls.established")) == bool(os.getenv("MATRIX_PASSWORD")) for s in children)
    assert children[-1]["attributes"]["db.response.status_code"]=="8134"
print("PASS",app,len(spans))
