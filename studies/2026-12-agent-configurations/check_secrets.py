"""Precision check for APL001: sort flagged values into likely live, development default and placeholder. Prints counts only; -v also lists
the values judged NOT live. No value is ever tested against a service.

Usage: python3 check_secrets.py OUTDIR
"""
import collections, json, math, os, re, sys
R = [json.loads(l) for l in open(sys.argv[1] + '/findings.jsonl')]
PH = re.compile(r'your|example|xxx|\*\*\*|<|>|change|placeholder|replace|insert|dummy|fake|sample|todo|none|_here|\.\.\.|0000|1234|redacted|\{|\}|\$', re.I)
DEV = re.compile(r'test|local|dev|admin|root|postgres|password|secret|demo|default|guest|user|minio|neo4j', re.I)


def ent(s): c = collections.Counter(s); return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


cat, files, show = collections.Counter(), collections.defaultdict(set), []
for i, r in enumerate(R):
    L = None
    for f in r['findings']:
        if f['rule_id'] != 'APL001': continue
        L = L or open(r['file'], encoding='utf-8', errors='replace').read().split('\n')
        v = L[f['line'] - 1][f['column'] - 1:f['end_column'] - 1] if f['line'] == f['end_line'] else ''
        v = v.strip('", '); core = re.sub(r'^(Bearer|Basic|token)\s+', '', v, flags=re.I)
        core = core.split('=', 1)[1] if re.match(r'^-{0,2}[A-Za-z_-]+=', core) else core
        if '://' in core and '@' in core: core = core.split('://', 1)[1].rsplit('@', 1)[0].split(':', 1)[-1]
        k = 'placeholder' if PH.search(core) else 'development default' if DEV.search(core) or len(core) < 12 else 'likely live' if ent(core) > 3.0 else 'unclear'
        cat[k] += 1; files[k].add(i)
        if k != 'likely live': show.append((k, core[:46]))
live = files['likely live']
print(dict(cat)); print({k: len(v) for k, v in files.items()}, 'files with a likely live value:', len(live), 'of', len(R), round(100 * len(live) / len(R), 1), '%')
print(collections.Counter(R[i]['client'] for i in live))
json.dump(dict(findings=dict(cat), files={k: len(v) for k, v in files.items()}, live_by_client=collections.Counter(R[i]['client'] for i in live)), open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'secrets_check.json'), 'w'), indent=1)
if '-v' in sys.argv:
    for s in sorted(set(show)): print(s)
