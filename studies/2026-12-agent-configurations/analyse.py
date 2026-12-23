"""Lint every collected configuration and write aggregate numbers only.

Usage: python3 analyse.py OUTDIR      (OUTDIR as written by collect.py; this folder sits in studies/<name>/ of the linter's repository)
Writes results.json here (aggregates, no repository names, no values) and OUTDIR/findings.jsonl (private, for the precision check).
"""
import collections, json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__)); OUT = sys.argv[1]
LINT = next(p for p in (os.path.join(HERE, '..', '..'), os.path.join(HERE, '..', '..', 'github', 'agent-permission-lint'))
            if os.path.isdir(os.path.join(p, 'agent_permission_lint')))
idx = [json.loads(l) for l in open(os.path.join(OUT, 'index.jsonl'))]


def lint(h):
    r = subprocess.run([sys.executable, '-m', 'agent_permission_lint', h['file'], '--format', 'json', '--fail-on', 'none'],
                       capture_output=True, text=True, cwd=LINT)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return dict(h, error='no output')
    if d['summary']['errors']: return dict(h, error='unparseable')
    return dict(h, findings=d['findings'])


def servers(h):
    try:
        t = open(h['file'], encoding='utf-8-sig').read()
        t = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or '', t, flags=re.S)
        t = re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m.group(1) or '', t)
        d = json.loads(t)
        s = d.get('mcpServers') or d.get('servers') or (d.get('mcp') or {}).get('servers') or {}
        return len(s) if isinstance(s, (dict, list)) else 0
    except Exception:
        return None


with ThreadPoolExecutor(8) as ex:
    rows = list(ex.map(lint, idx))
excl = collections.Counter(); ok = []
for r in rows:
    if 'error' in r: excl[r['error']] += 1; continue
    r['servers'] = servers(r)
    if r['servers'] is None: excl['unparseable'] += 1
    elif r['servers'] == 0: excl['no servers'] += 1
    else: ok.append(r)
with open(os.path.join(OUT, 'findings.jsonl'), 'w') as f:
    f.writelines(json.dumps(r) + '\n' for r in ok)


def share(pred, rs):
    k = sum(1 for r in rs if pred(r)); return dict(files=k, percent=round(100 * k / len(rs), 1))


def table(rs):
    rules = sorted({f['rule_id'] for r in rs for f in r['findings']})
    names = {f['rule_id']: (f['rule'], f['severity']) for r in rs for f in r['findings']}
    return dict(files=len(rs), servers=sum(r['servers'] for r in rs), any=share(lambda r: r['findings'], rs) if rs else None,
                high=share(lambda r: any(f['severity'] == 'high' for f in r['findings']), rs),
                rules={x: dict(share(lambda r: any(f['rule_id'] == x for f in r['findings']), rs), rule=names[x][0], severity=names[x][1]) for x in rules})


res = dict(collected=len(idx), excluded=dict(excl), sampling=json.load(open(os.path.join(OUT, 'sampling.json'))), all=table(ok),
           by_client={c: table([r for r in ok if r['client'] == c]) for c in sorted({r['client'] for r in ok})})
LAUNCH = re.compile(r'"(npx|uvx|bunx|pipx|docker|podman|pnpm|yarn|npm|pip|uv)(\.cmd|\.exe)?"')
launch = [r for r in ok if LAUNCH.search(open(r['file'], encoding='utf-8', errors='replace').read())]
res['launcher'] = dict(files=len(launch), unpinned=sum(any(f['rule_id'] == 'APL003' for f in r['findings']) for r in launch))
json.dump(res, open(os.path.join(HERE, 'results.json'), 'w'), indent=1)
print(res['collected'], res['excluded'], res['all']['files'], res['all']['servers'], res['all']['any'], res['all']['high'])
for k, v in sorted(res['all']['rules'].items(), key=lambda x: -x[1]['files']): print(k, v['files'], v['percent'], v['severity'], v['rule'])
for c, t in res['by_client'].items(): print(c, t['files'], t['any']['percent'], t['high']['percent'], {k: v['percent'] for k, v in t['rules'].items()})
