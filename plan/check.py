"""Offline consistency checks for the handoff, not for the proposed runtime."""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, f'duplicate JSON field {key}')
        out[key] = value
    return out


def load(path):
    return json.loads((ROOT / path).read_text(), object_pairs_hook=unique)


def index(rows):
    result = {row['id']: row for row in rows}
    require(len(rows) == len(result), 'duplicate ID')
    return result


def closure(rows, field):
    done = {}
    while len(done) < len(rows):
        ready = [i for i, row in rows.items() if i not in done
                 and set(row[field]) <= done.keys()]
        require(ready, f'cycle or unknown dependency: {rows.keys() - done.keys()}')
        for key in ready:
            parents = rows[key][field]
            done[key] = set(parents).union(*(done[p] for p in parents))
    return done


def work():
    plan = load('plan/tasks.json')
    tasks = index(plan['tasks'])
    parents = closure(tasks, 'needs')
    stop = plan['default_stop']
    core = {i for i in tasks if tasks[i]['milestone'] != 'M4'}
    require(parents[stop] | {stop} == core, 'v1 gate misses work or includes preview')
    tests = set(re.findall(r'^\| (C\d+) \|',
                 (ROOT / 'docs/conformance.md').read_text(), re.M))
    require(tests and tests == {x for t in tasks.values() for x in t['checks']},
            'coverage reference mismatch')
    for key, row in tasks.items():
        require((ROOT / row['spec']).is_file() and row['owns'] and row['done'], key)
        for other in tasks:
            if key >= other or key in parents[other] or other in parents[key]:
                continue
            for a in map(Path, row['owns']):
                for b in map(Path, tasks[other]['owns']):
                    require(not (a == b or a in b.parents or b in a.parents),
                            f'concurrent scope conflict: {key} {other} {a} {b}')
    print(f'{len(core)} local tickets + {len(tasks)-len(core)} preview; '
          f'{len(tests)} checks; dependency and ownership checks passed')
    pending = set(core)
    while pending:
        ready = sorted(k for k in pending if not parents[k] & pending)
        print('Ready wave:', ' '.join(ready))
        pending.difference_update(ready)


def examples():
    traces = load('examples/scenarios.json')
    config = load('examples/' + traces['registry'])
    targets = index(config['targets'])
    graphs = index(config['graphs'])
    claims = index(traces['claims'])
    closure(claims, 'deps')
    for workflow in index(config['workflows']).values():
        require(('on' in workflow) != ('schedule' in workflow), 'ambiguous trigger')
        closure(index(workflow['steps']), 'after')
        for step in workflow['steps']:
            require(step['target'] in targets, step['id'])
            if 'requires_fresh' in step:
                guard = step['requires_fresh']
                require(guard['graph'] in graphs and set(guard['claims']) <= claims.keys(),
                        'unknown guard')
    bindings = set()
    for row in config['maintenance']:
        pair = row['graph'], row['claim']
        require(pair not in bindings and pair[0] in graphs and pair[1] in claims
                and row['target'] in targets, f'bad binding {pair}')
        bindings.add(pair)
    cases = index(traces['cases'])
    for case, trace in cases.items():
        handles = set()
        for step in trace['steps']:
            if 'claim' in step:
                require(step['claim'] in claims, case)
            if 'run' in step:
                require(step['run'] in handles, f'unknown run: {case} {step}')
            expect = step['expect']
            for field in ('stale', 'quarantined', 'revisions'):
                require(set(expect.get(field, [])) <= claims.keys(), case)
            starts = expect['starts']
            require(sorted(starts) == starts and set(starts) <= targets.keys(), case)
            for target in starts:
                count = sum(h.startswith(target + ':') for h in handles)
                handles.add(f'{target}:{count + 1}')
    print(f'{len(cases)} scenario references and registry DAGs checked')


def links():
    for path in [ROOT / 'DESIGN.md', ROOT / 'IMPLEMENTATION.md',
                 *sorted((ROOT / 'docs').glob('*.md'))]:
        for url in re.findall(r'\]\(([^)]+)\)', path.read_text()):
            if not url.startswith('https://'):
                require((path.parent / url).is_file(), f'broken link: {url}')
    print('Local documentation links checked')


if __name__ == '__main__':
    work()
    examples()
    links()
