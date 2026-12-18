#!/usr/bin/env python3
import sys,os,re,subprocess,threading,ipaddress
if os.geteuid()!=0: os.execvp("sudo",["sudo",sys.executable]+sys.argv)
flags={"--alive","--ips","--ascii"}; args=[x for x in sys.argv[1:] if x in flags]; f=""
for x in reversed(sys.argv[1:]):
    if x not in flags: f=x; break
ips="--ips" in args; a="--alive" in args; asc="--ascii" in args
# reversed semantics: unresponsive = good, responsive = bad
GOOD="✔" if asc else "🟢"
BAD="✖" if asc else "🔴"
ERR="⚪"
groups={"Linux":[],"Windows":[],"Other":[],"Unresponsive":[]}
def s(i):
    try:
        o=subprocess.run(["ping","-c","1","-W","2",i],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4).stdout.decode(errors="ignore")
        m=re.search(r"ttl=(\d+)",o,re.I)
        if m:
            if ips: groups["Linux"].append(i); return
            t=int(m.group(1)); init=64 if t<=64 else 128 if t<=128 else 255
            try:
                tr=subprocess.run(["traceroute","-I","-n","-q","1","-w","2","-m","20",i],
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30).stdout.decode(errors="ignore")
                hops=str(len(re.findall(r"^ *\d+",tr,re.M)))
            except: hops="-"
            k={64:"Linux",128:"Windows",255:"Other"}[init]
            groups[k].append(f"{BAD} {i:<16}(TTL {t:>3}, init {init:>3}, hops {hops:>2})")
        elif not ips and not a: groups["Unresponsive"].append(f"{GOOD} {i:<16}")
    except Exception as e:
        if not ips: groups["Unresponsive"].append(f"{ERR} {i:<16}{e}")
if not f: sys.exit("Usage: pingcheck.py [--alive|--ips|--ascii] <hosts-file>")
ts=[]
for l in open(f):
    i=l.strip()
    if i and not i.startswith('#'):
        th=threading.Thread(target=s,args=(i,)); th.start(); ts.append(th)
for th in ts: th.join()
if ips: print("\n".join(sorted(set(sum(groups.values(),[])),key=ipaddress.IPv4Address)))
else:
    for k in ("Linux","Windows","Other","Unresponsive"):
        if groups[k]: print(f"\n{k}\n"+"\n".join(sorted(groups[k])))
