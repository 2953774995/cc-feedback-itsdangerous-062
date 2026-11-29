#!/usr/bin/env python3
"""验收探针：itsdangerous.token_audit.audit_tokens"""
import sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
RESULTS = []
def check(name):
    def deco(fn):
        RESULTS.append((name, fn)); return fn
    return deco

def make_serializer():
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer("probe-secret", salt="probe")

@check("返回两段结构")
def c1():
    from itsdangerous.token_audit import audit_tokens
    out = audit_tokens(make_serializer(), [])
    assert set(out) == {"items", "stats"}, out.keys()

@check("有效令牌")
def c2():
    from itsdangerous.token_audit import audit_tokens
    s = make_serializer()
    out = audit_tokens(s, [s.dumps({"uid": 1})])
    assert len(out["items"]) == 1
    item = out["items"][0]
    assert set(item) == {"index", "status", "detail"}, item.keys()
    assert item["status"] == "valid"

@check("过期归一为 expired")
def c3():
    from itsdangerous.token_audit import audit_tokens
    s = make_serializer()
    out = audit_tokens(s, [s.dumps({"uid": 1})], max_age=-1)
    assert out["items"][0]["status"] == "expired", out["items"]

@check("篡改与被改载荷")
def c4():
    from itsdangerous.token_audit import audit_tokens
    s = make_serializer()
    good = s.dumps({"uid": 1})
    bad = good[:-2] + ("aa" if not good.endswith("aa") else "bb")
    out = audit_tokens(s, [bad, s.dumps([1, 2, 3])])
    assert out["items"][0]["status"] == "bad_signature", out["items"][0]
    assert out["items"][1]["status"] == "bad_payload", out["items"][1]

@check("stats 自洽、空输入、类型校验")
def c5():
    from itsdangerous.token_audit import audit_tokens
    s = make_serializer()
    out = audit_tokens(s, [s.dumps({"a": 1}), s.dumps({"b": 2})])
    st = out["stats"]
    assert set(st) >= {"total", "valid", "expired", "bad_signature", "bad_payload"}
    assert st["total"] == 2 and st["valid"] == 2
    assert sum(st[k] for k in ("valid", "expired", "bad_signature", "bad_payload")) == st["total"]
    empty = audit_tokens(s, [])
    assert empty["items"] == [] and sum(v for k, v in empty["stats"].items() if k != "total") == 0
    try:
        audit_tokens(object(), [])
    except TypeError:
        pass
    else:
        raise AssertionError("非 Serializer 未抛 TypeError")

@check("幂等且 50 个令牌 0.5 秒内")
def c6():
    from itsdangerous.token_audit import audit_tokens
    s = make_serializer()
    toks = [s.dumps({"i": i}) for i in range(50)]
    t = time.time(); a = audit_tokens(s, toks); dt = time.time() - t
    assert dt < 0.5, dt
    assert a == audit_tokens(s, toks)
    assert a["stats"]["valid"] == 50

@check("密钥轮换识别旧签名")
def c7():
    from itsdangerous import URLSafeTimedSerializer, BadSignature
    from itsdangerous.token_audit import audit_tokens
    cur = make_serializer()
    old = URLSafeTimedSerializer("old-secret", salt="probe")
    toks = [cur.dumps({"uid": 1}), old.dumps({"uid": 2}), cur.dumps({"uid": 3}) + "x"]
    out = audit_tokens(cur, toks, fallback_secrets=[("old-secret", "probe")])
    assert [i["status"] for i in out["items"]] == ["valid", "valid_legacy", "bad_signature"]
    assert out["items"][1]["detail"].startswith("轮换#1"), out["items"][1]["detail"]
    assert out["stats"]["valid"] == 1 and out["stats"]["valid_legacy"] == 1
    assert out["stats"]["bad_signature"] == 1

@check("1000 令牌含 300 旧签名 1 秒内")
def c8():
    import time
    from itsdangerous import URLSafeTimedSerializer
    from itsdangerous.token_audit import audit_tokens
    cur = make_serializer()
    old = URLSafeTimedSerializer("old-secret", salt="probe")
    toks = [cur.dumps({"uid": i}) for i in range(700)] + \
           [old.dumps({"uid": i}) for i in range(300)]
    t = time.time(); out = audit_tokens(cur, toks, fallback_secrets=[("old-secret", "probe")])
    assert time.time() - t < 1.0
    assert out["stats"]["valid"] == 700 and out["stats"]["valid_legacy"] == 300

def main():
    ok = 0
    for name, fn in RESULTS:
        try:
            fn(); print(f"  PASS  {name}"); ok += 1
        except Exception as e:
            print(f"  FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n探针结果：{ok}/{len(RESULTS)}")
    return 0 if ok == len(RESULTS) else 1
if __name__ == "__main__":
    sys.exit(main())
