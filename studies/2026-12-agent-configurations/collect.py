"""Collect public MCP client configurations through the GitHub code search API (needs an authenticated `gh`).

Usage: python3 collect.py OUTDIR [pages per query]
Writes raw files to OUTDIR/raw/<client>/<n>/<file name the linter expects> and OUTDIR/index.jsonl.
OUTDIR holds third-party files that may contain live credentials: keep it out of version control and delete it after analysis.
"""
import base64, json, os, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

OUT, PAGES = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 6
Q = {  # client: (query, path pattern, file name written)
    'claude-code': ('mcpServers filename:.mcp.json', r'(^|/)\.mcp\.json$', '.mcp.json'),
    'cursor': ('mcpServers filename:mcp.json path:.cursor', r'(^|/)\.cursor/mcp\.json$', '.cursor/mcp.json'),
    'vscode': ('servers filename:mcp.json path:.vscode', r'(^|/)\.vscode/mcp\.json$', '.vscode/mcp.json'),
    'claude-desktop': ('mcpServers filename:claude_desktop_config.json', r'(^|/)claude_desktop_config\.json$', 'claude_desktop_config.json'),
    'gemini-cli': ('mcpServers filename:settings.json path:.gemini', r'(^|/)\.gemini/settings\.json$', '.gemini/settings.json'),
}
SKIP = re.compile(r'(^|/)(tests?|__tests__|fixtures?|examples?|samples?|demos?|templates?|docs?|node_modules|vendor|third_party)(/|$)', re.I)


def gh(*a):
    return subprocess.run(['gh', 'api', *a], capture_output=True, text=True)


hits, seen_repo, seen_sha, stats = [], set(), set(), {}
for client, (q, pat, name) in Q.items():
    st = stats[client] = dict(total=None, returned=0, wrong_path=0, test_or_example=0, repeat_repo=0, duplicate=0, kept=0)
    for page in range(1, PAGES + 1):
        for attempt in range(4):
            r = gh('-X', 'GET', 'search/code', '-f', f'q={q}', '-F', 'per_page=100', '-F', f'page={page}')
            if r.returncode == 0:
                break
            time.sleep(25)
        else:
            print('gave up', client, page, r.stderr[:120], flush=True); break
        d = json.loads(r.stdout); st['total'] = d['total_count']
        for it in d['items']:
            st['returned'] += 1
            repo = it['repository']['full_name']
            if not re.search(pat, it['path']): st['wrong_path'] += 1
            elif SKIP.search(it['path']): st['test_or_example'] += 1
            elif (client, repo) in seen_repo: st['repeat_repo'] += 1
            elif it['sha'] in seen_sha: st['duplicate'] += 1
            else:
                seen_repo.add((client, repo)); seen_sha.add(it['sha']); st['kept'] += 1
                hits.append(dict(client=client, repo=repo, path=it['path'], sha=it['sha'], name=name))
        time.sleep(6.5)
        if len(d['items']) < 100: break
    print(client, st, flush=True)


def fetch(a):
    i, h = a
    r = gh(f"repos/{h['repo']}/git/blobs/{h['sha']}", '--jq', '.content')
    if r.returncode: return None
    p = os.path.join(OUT, 'raw', h['client'], f'{i:04d}', h['name'])
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'wb').write(base64.b64decode(r.stdout))
    return dict(h, n=i, file=p)


with ThreadPoolExecutor(6) as ex:
    done = [x for x in ex.map(fetch, enumerate(hits)) if x]
with open(os.path.join(OUT, 'index.jsonl'), 'w') as f:
    f.writelines(json.dumps(x) + '\n' for x in done)
json.dump(stats, open(os.path.join(OUT, 'sampling.json'), 'w'), indent=1)
print('fetched', len(done), 'of', len(hits))
