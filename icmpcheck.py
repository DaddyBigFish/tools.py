#!/usr/bin/env python3
import sys,os,subprocess,threading,datetime
if os.geteuid()!=0: os.execvp("sudo",["sudo",sys.executable]+sys.argv)
flags={"--vulnerable","--ascii"}; args=sys.argv[1:]
v="--vulnerable" in args; asc="--ascii" in args; f=""
for a in reversed(args):
    if a not in flags: f=a; break
VULN="✔" if asc else "🟢"
SAFE="✖" if asc else "🔴"
ERR="[!]" if asc else "⚪"
if asc:
    print("""
+--------+---------------------------------------------------+
| Status | Meaning
+--------+---------------------------------------------------+
| ✔      | VULNERABLE      (answers ICMP timestamp)
| ✖      | NOT VULNERABLE  (no reply/filtered)
| [!]    | ERROR           (hping3 missing / request failed)
+--------+---------------------------------------------------+""")
else:
    print("""
+--------+---------------------------------------------------+
| Status | Meaning
+--------+---------------------------------------------------+
| 🟢     | VULNERABLE      (answers ICMP timestamp)
| 🔴     | NOT VULNERABLE  (no reply/filtered)
| ⚪     | ERROR           (hping3 missing / request failed)
+--------+---------------------------------------------------+""")
res=[]
def s(i):
    try:
        o=subprocess.run(["hping3","--icmp","--icmptype","13","-c","1",i],
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4).stdout.decode(errors="ignore")
        if "ICMP timestamp: Originate" in o:
            out=[f"{VULN} {i}"]
            for l in o.splitlines():
                if "timestamp:" in l.lower():
                    out.append("   ICMP: "+l.split(":",1)[1].strip())
                    t="   UTC:  "
                    for p in l.split():
                        if "=" in p:
                            try:
                                k,val=p.split("="); ms=int(val)%86400000
                                d=datetime.datetime.now(datetime.timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)+datetime.timedelta(milliseconds=ms)
                                t+=k+"="+d.strftime("%H:%M:%S")+" "
                            except: pass
                    out.append(t.rstrip()); break
            res.append("\n".join(out))
        elif not v: res.append(f"{SAFE} {i}")
    except Exception as e:
        res.append(f"{ERR} {i} {e}")
if not f: sys.exit("Usage: icmpcheck.py [--vulnerable|--ascii] <hosts-file>")
ts=[]
for l in open(f):
    i=l.strip()
    if i and not i.startswith('#'):
        th=threading.Thread(target=s,args=(i,)); th.start(); ts.append(th)
for th in ts: th.join()
for r in res: print(r)
