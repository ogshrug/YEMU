"""
The process graph of a run: processes, the files they dropped and the hosts they reached, with edges for spawn,
injection, file drop, running a dropped file and network connections. Built from the behaviour events (the
report's, or a corpus case's); the report page draws it.

Node ids: "p:<pid>", "f:<path>", "h:<ip or name>". Edge kinds: spawn, inject, drop, ran, connect.
"""

import ipaddress

DROPS = frozenset({"write", "created", "create", "rename", "chmod"})
CONNECTS = frozenset({"connect", "send", "sendto", "tls", "http"})
INJECTS = frozenset({"inject", "tamper"})
MAX_NODES = 400  # a bigger graph can't be read; the report's tables have the rest


def _local(address):
    try:
        ip = ipaddress.ip_address(str(address))
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def build(events):
    """events: behaviour dicts ({type, action, pid, ppid, process_name, cmdline, path, dst_ip, ...}) in time order.
    Returns {"nodes": [{id, kind, label, detail}], "edges": [{src, dst, kind}], "truncated": int}."""
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    truncated = 0

    def node(nid, kind, text, detail=""):
        nonlocal truncated
        if nid in nodes:
            if detail and not nodes[nid]["detail"]:
                nodes[nid]["detail"] = detail
            return nid
        if len(nodes) >= MAX_NODES:
            truncated += 1
            return None
        nodes[nid] = {"id": nid, "kind": kind, "label": text, "detail": detail}
        return nid

    def process(pid, name="", cmdline=""):
        pid = str(pid or "")
        if not pid or pid in ("unknown", "N/A", "-1"):
            return None
        nid = node(f"p:{pid}", "process", f"{name or '?'} ({pid})", cmdline)
        if nid and name and nodes[nid]["label"].startswith("? "):
            nodes[nid]["label"] = f"{name} ({pid})"
        return nid

    def edge(src, dst, kind):
        if src and dst and src != dst:
            edges.setdefault((src, dst, kind), {"src": src, "dst": dst, "kind": kind})

    dropped = set()
    for e in events:
        kind, action = e.get("type"), e.get("action")
        name, cmdline = e.get("process_name", ""), e.get("cmdline", "")
        if kind == "process":
            if action == "fork" and e.get("child_pid"):
                edge(process(e.get("pid"), name, cmdline), process(e["child_pid"], name, cmdline), "spawn")
            elif action in ("execute", "start", "create"):
                me = process(e.get("pid"), name, cmdline)
                if me:  # an exec replaces what a forked child shows
                    nodes[me]["label"], nodes[me]["detail"] = f"{name or '?'} ({e.get('pid')})", cmdline
                edge(process(e.get("ppid")), me, "spawn")
                path = e.get("path", "")
                if path in dropped:
                    edge(f"f:{path}", me, "ran")
            elif action in INJECTS:
                target = process(e.get("target_pid"), (e.get("path") or "").replace("\\", "/").rsplit("/", 1)[-1])
                edge(process(e.get("pid"), name, cmdline), target, "inject")
        elif kind == "file" and action in DROPS and e.get("path") and e.get("source") not in ("diskdiff", "fsdiff"):
            me = process(e.get("pid"), name, cmdline)
            edge(process(e.get("ppid")), me, "spawn")
            if me:
                path = e.get("dest") or e["path"] if action == "rename" else e["path"]
                dropped.add(path)
                edge(me, node(f"f:{path}", "file", path.replace("\\", "/").rsplit("/", 1)[-1] or path, path), "drop")
        elif kind == "network" and action in CONNECTS:
            where = e.get("dst_ip") or e.get("domain")
            me = process(e.get("pid"), name, cmdline) if where and not _local(where) else None
            edge(process(e.get("ppid")), me, "spawn")
            if me:
                port = e.get("dst_port")
                text = f"{where}:{port}" if port not in (None, "") else str(where)
                edge(me, node(f"h:{text}", "host", text, text), "connect")
    # a dropped file nothing ran and nothing else points at stays: it's what the sample left behind
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "truncated": truncated}


def layout(graph):
    """[(node id, column, row)]: a tree read left to right, one row per node in depth-first order, so a chain
    (spawned, dropped, ran) steps down and right and no two nodes share a row. A node reached twice is drawn
    under the first; its other edges are drawn as they are."""
    children: dict[str, list] = {}
    has_parent = set()
    for e in graph["edges"]:
        children.setdefault(e["src"], []).append(e["dst"])
        has_parent.add(e["dst"])
    ids = [n["id"] for n in graph["nodes"]]
    placed: dict[str, int] = {}
    out: list[tuple[str, int, int]] = []
    for root in [i for i in ids if i not in has_parent] + ids:  # roots first; then anything only in a cycle
        stack = [(root, 0)]
        while stack:
            nid, col = stack.pop()
            if nid in placed:
                continue
            placed[nid] = col
            out.append((nid, col, len(out)))
            stack.extend((c, col + 1) for c in reversed(children.get(nid, [])) if c not in placed)
    return out


def chain(graph, start, end):
    """The node ids on a path from start to end following edges (any kind), or [] when there is none."""
    out: dict[str, list] = {}
    for e in graph["edges"]:
        out.setdefault(e["src"], []).append(e["dst"])
    paths = [[start]]
    seen = {start}
    while paths:
        path = paths.pop(0)
        if path[-1] == end:
            return path
        for nxt in out.get(path[-1], []):
            if nxt not in seen:
                seen.add(nxt)
                paths.append([*path, nxt])
    return []
