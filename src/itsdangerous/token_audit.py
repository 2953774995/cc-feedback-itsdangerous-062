"""令牌体检与密钥轮换复核入口。

把 :meth:`Serializer.loads` 抛出的各类异常归一化成固定码表，
让上层无需再用 ``except Exception`` 笼统吞掉失败原因；同时支持在
主密钥验签失败时，用轮换下来的旧 ``(secret, salt)`` 依次复验。
"""

from __future__ import annotations

import collections.abc as cabc
import typing as t

from .exc import BadPayload
from .exc import BadSignature
from .exc import SignatureExpired
from .serializer import Serializer

_TToken = str | bytes
_TFallback = tuple[str | bytes, str | bytes | None]

#: 归一化后的全部状态码，``stats`` 中除 ``total`` 外的键即取自这里。
_STATUSES: cabc.Sequence[str] = (
    "valid",
    "expired",
    "bad_signature",
    "bad_payload",
    "valid_legacy",
)


def _load(
    serializer: Serializer[t.Any], token: _TToken, max_age: int | float | None
) -> t.Any:
    """按 ``max_age`` 语义调用 ``loads``，异常原样向上抛。"""
    if max_age is None:
        return serializer.loads(token)

    return serializer.loads(token, max_age=max_age)


def _try_legacy(
    legacy_serializers: cabc.Sequence[tuple[int, Serializer[t.Any]]], token: _TToken
) -> tuple[str, str] | None:
    """用旧密钥序列化器依次复验，命中则返回 ``(status, detail)``。"""
    for index, legacy_serializer in legacy_serializers:
        try:
            legacy_serializer.loads(token)
        except (BadSignature, BadPayload):
            continue

        return "valid_legacy", f"轮换#{index}"

    return None


def audit_tokens(
    serializer: Serializer[t.Any],
    tokens: cabc.Iterable[_TToken],
    max_age: int | float | None = None,
    fallback_secrets: cabc.Sequence[_TFallback] = (),
) -> dict[str, t.Any]:
    """批量复核签名令牌，把失败原因归一化成状态码表。

    :param serializer: 用于验签的 :class:`~itsdangerous.Serializer` 实例，
        传入其他类型会抛 :class:`TypeError`。
    :param tokens: 待复核的令牌序列。
    :param max_age: 传入时按 ``serializer.loads(token, max_age=...)``
        语义判定，:class:`~itsdangerous.SignatureExpired` 归一为
        ``expired``。
    :param fallback_secrets: 轮换下来的 ``(secret, salt)`` 序列。主密钥
        验签失败时按顺序用同类型序列化器复验，命中记为
        ``valid_legacy``，``detail`` 形如 ``轮换#1``。
    :return: ``{"items": [...], "stats": {...}``。``items`` 每项含
        ``index`` / ``status`` / ``detail``；``stats`` 含 ``total`` 及
        各状态计数，各状态计数之和等于 ``total``。
    """
    if not isinstance(serializer, Serializer):
        raise TypeError(
            "serializer 必须是 itsdangerous.Serializer 的实例，"
            f"实际收到 {type(serializer).__name__!r}"
        )

    items: list[dict[str, t.Any]] = []
    stats: dict[str, int] = {status: 0 for status in _STATUSES}
    legacy_serializers: list[tuple[int, Serializer[t.Any]]] | None = None

    for index, token in enumerate(tokens):
        try:
            payload = _load(serializer, token, max_age)
        except SignatureExpired:
            # 签名本身有效，只是超出 max_age；不再尝试旧密钥。
            status, detail = "expired", "签名已过期"
        except BadPayload:
            # 签名有效但载荷无法反序列化。
            status, detail = "bad_payload", "载荷无法反序列化"
        except BadSignature:
            status, detail = "bad_signature", "签名校验失败"

            if fallback_secrets:
                # 惰性构建一次，供整批复用。
                if legacy_serializers is None:
                    legacy_serializers = [
                        (
                            legacy_index,
                            t.cast(
                                Serializer[t.Any],
                                type(serializer)(secret, salt=salt),
                            ),
                        )
                        for legacy_index, (secret, salt) in enumerate(
                            fallback_secrets, start=1
                        )
                    ]

                legacy_hit = _try_legacy(legacy_serializers, token)

                if legacy_hit is not None:
                    status, detail = legacy_hit
        else:
            if isinstance(payload, dict):
                status, detail = "valid", "签名与载荷校验通过"
            else:
                status, detail = "bad_payload", "载荷不是 dict 对象"

        items.append({"index": index, "status": status, "detail": detail})
        stats[status] += 1

    return {"items": items, "stats": {"total": len(items), **stats}}
