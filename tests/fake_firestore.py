"""A tiny in-memory stand-in for the Firestore client, enough for FirestoreState (tests only)."""
import copy


class _Snap:
    def __init__(self, id_, data):
        self.id, self._d = id_, data
        self.exists = data is not None

    def to_dict(self):
        return copy.deepcopy(self._d)


class _Union:
    def __init__(self, vals):
        self.vals = list(vals)


class _Doc:
    def __init__(self, store, path):
        self.store, self.path = store, path
        self.id = path.rsplit("/", 1)[-1]

    def collection(self, name):
        return _Col(self.store, f"{self.path}/{name}")

    def get(self, transaction=None):
        self.store.check()
        return _Snap(self.id, self.store.docs.get(self.path))

    def set(self, data, merge=False):
        self.store.check()
        cur = self.store.docs.get(self.path) if merge else None
        new = copy.deepcopy(cur) if cur else {}
        for k, v in data.items():
            if isinstance(v, _Union):
                new[k] = sorted(set(new.get(k, [])) | set(v.vals))
            else:
                new[k] = copy.deepcopy(v)
        self.store.docs[self.path] = new

    def delete(self):
        self.store.docs.pop(self.path, None)


class _Col:
    def __init__(self, store, path):
        self.store, self.path = store, path

    def document(self, id_):
        return _Doc(self.store, f"{self.path}/{id_}")

    def _children(self):
        pre = self.path + "/"
        return sorted(p for p in self.store.docs if p.startswith(pre) and "/" not in p[len(pre):])

    def stream(self):
        self.store.check()
        return [_Snap(p.rsplit("/", 1)[-1], self.store.docs[p]) for p in self._children()]

    def list_documents(self):
        return [_Doc(self.store, p) for p in self._children()]


class _Txn:
    """Writes apply immediately; good enough because the fake has no concurrency."""
    def set(self, ref, data, merge=False):
        ref.set(data, merge=merge)


class FakeFirestore:
    def __init__(self):
        self.docs = {}
        self.down = False

    def check(self):
        if self.down:
            raise ConnectionError("firestore unreachable")

    def collection(self, name):
        return _Col(self, name)

    def transaction(self):
        return _Txn()


def fake_kit():
    """(client, transactional, array_union) to hand to FirestoreState."""
    return FakeFirestore(), (lambda f: (lambda txn, *a: f(txn, *a))), _Union
