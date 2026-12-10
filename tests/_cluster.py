"""In-process 3-node cluster: node apps wired through TestClients, no ports (PLAN step 9)."""
import threading
from fastapi.testclient import TestClient
from pqchain import node, crypto_utils as cu

N = 3


class Net:
    """Fake `http` object for create_app(http=...). Routes http://nodeI/... to node I's TestClient."""
    def __init__(self):
        self.clients = {}
        self.down = set()
        self.log = []

    def _route(self, url):
        host, _, path = url[len("http://"):].partition("/")
        if host in self.down:
            raise ConnectionError(f"{host} down")
        return self.clients[host], "/" + path

    def post(self, url, json=None, **kw):
        self.log.append(("POST", url))
        c, p = self._route(url)
        return c.post(p, json=json)

    def get(self, url, params=None, **kw):
        self.log.append(("GET", url))
        c, p = self._route(url)
        return c.get(p, params=params)


class Cluster:
    def __init__(self, tmp_path, keys):
        self.keys = keys  # [(pk, sk)] * N
        self.tmp = tmp_path
        self.net = Net()
        self.pks = [k[0] for k in keys]
        self.apps = {}
        for i in range(N):
            self.start(i)

    def name(self, i):
        return f"node{i}"

    def start(self, i):
        peers = [f"http://{self.name(j)}" for j in range(N) if j != i]
        app = node.create_app(str(self.tmp / f"n{i}.db"), self.keys[i][0], self.keys[i][1],
                              authorized=self.pks, peers=peers, round_robin=True, http=self.net)
        self.apps[i] = app
        self.net.clients[self.name(i)] = TestClient(app, raise_server_exceptions=False)

    def c(self, i):
        return self.net.clients[self.name(i)]

    def chain(self, i):
        return self.apps[i].state.chain

    def tips(self):
        return [self.chain(i).tip.block_hash for i in range(N)]

    def heights(self):
        return [len(self.chain(i).chain) for i in range(N)]

    def turn(self):
        """index of node whose turn it is for the next block (by node 0's view)."""
        return len(self.chain(0).chain) % N

    def submit(self, i, doc_id, content=b"x"):
        return self.c(i).post("/submit", files={"file": ("f", content)}, data={"doc_id": doc_id})

    def propose(self, i):
        return self.c(i).post("/propose")


def run_with_timeout(fn, seconds=20):
    """Run fn in a thread; return (finished, result). Detects distributed deadlock."""
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", fn()), daemon=True)
    t.start(); t.join(seconds)
    return (not t.is_alive()), out.get("r")
