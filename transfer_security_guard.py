"""Local-only suspicious crypto-transfer message checker.

This tool deliberately has no exchange integration, URL fetching, credential
handling, persistence, custody, or transaction capability. It evaluates text
pasted into the page with transparent heuristic rules only.
"""

from __future__ import annotations

import argparse
import re
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


RULES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "urgent_pressure",
        "긴급·시간 압박",
        r"지금|즉시|당장|긴급|마감|[0-9]+분 안|(?a:\b(?:within [0-9]+ (?:minutes?|hours?)|urgent|immediately|expires?|expired|expiring)\b)",
        ("전송을 멈추고 시간 압박에 반응하지 마세요.",),
    ),
    (
        "secret_request",
        "비밀정보 요구",
        r"시드 ?문구|복구 ?문구|니모닉|비밀번호|인증 ?코드|(?a:\b(?:private keys?|seed phrases?|recovery phrases?|passwords?|2fa|otp)\b)",
        ("시드 문구, 비밀번호, 2FA/OTP 코드는 누구에게도 공유하지 마세요.",),
    ),
    (
        "payment_demand",
        "보증금·벌금 등 송금 요구",
        r"보안 ?(보증금|예치금)|벌금|해제 ?수수료|검증 ?수수료|(?a:\b(?:security deposits?|fines?|unlock fees?|verification fees?)\b)",
        ("보증금·벌금·해제 수수료 요구를 근거로 송금하지 마세요.",),
    ),
    (
        "unknown_recipient_pressure",
        "낯선 수취 주소로의 송금 압박",
        r"이 주소로|아래 주소로|지갑 주소|새 주소|(?a:\b(?:wallet address(?:es)?|send (?:it )?to|transfer (?:it )?to)\b)",
        ("수취 주소는 공식 거래소 앱의 입금 화면에서 직접 다시 확인하세요.",),
    ),
)

URL_RE = re.compile(
    r"""(?ix)
    (?<![\w@.-])
    (?:
        https?://[^\s<>"']+
        | www\.[^\s<>"']+
        | (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?:/[^\s<>"']*)?
    )
    """
)
SHORTENER_DOMAINS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly"}
OFFICIAL_DOMAINS = {"upbit.com", "binance.com"}
MAX_MESSAGE_CHARS = 12_000
# One form field. A four-byte UTF-8 character can expand to 12 encoded bytes.
MAX_FORM_BODY_BYTES = len(b"message=") + MAX_MESSAGE_CHARS * 12
INPUT_LIMIT_KO = f"메시지는 {MAX_MESSAGE_CHARS:,}자까지 검사할 수 있습니다."
INPUT_TOO_LONG_KO = f"{INPUT_LIMIT_KO} 내용을 줄인 뒤 다시 제출해 주세요."
INVALID_FORM_KO = "입력을 읽지 못했습니다. 메시지를 다시 제출해 주세요."


def _domain(url: str) -> str:
    """Extract a display-only lowercase hostname without opening the URL."""
    candidate = re.sub(r"(?i)^https?://", "", url).split("/", 1)[0]
    candidate = candidate.split("?", 1)[0].split("#", 1)[0]
    return candidate.split("@")[-1].split(":", 1)[0].lower().strip(".")


def _is_official_domain(domain: str) -> bool:
    return any(domain == allowed or domain.endswith("." + allowed) for allowed in OFFICIAL_DOMAINS)


def _valid_content_length(value: str | None) -> int | None:
    """Return a safe body length, rejecting malformed or oversized requests."""
    try:
        length = int(value or "")
    except (TypeError, ValueError):
        return None
    return length if 0 < length <= MAX_FORM_BODY_BYTES else None


def analyze_message(message: object) -> dict[str, object]:
    """Return local heuristic flags for a pasted message without side effects."""
    text = str(message or "").strip()
    flags: list[dict[str, str]] = []
    for code, title_ko, pattern, steps in RULES:
        if re.search(pattern, text, flags=re.IGNORECASE):
            flags.append({"code": code, "title_ko": title_ko, "detail_ko": steps[0]})

    seen_domains: set[str] = set()
    for url in URL_RE.findall(text):
        domain = _domain(url)
        if not domain or domain in seen_domains:
            continue
        seen_domains.add(domain)
        if domain in SHORTENER_DOMAINS:
            flags.append({
                "code": "shortened_url", "title_ko": "단축 URL",
                "detail_ko": "단축 링크는 목적지를 확인하기 어렵습니다. 열거나 로그인하지 마세요.",
            })
        elif not _is_official_domain(domain):
            flags.append({
                "code": "unrecognized_url", "title_ko": "공식 확인 전 URL",
                "detail_ko": "알 수 없는 링크를 열지 말고, 거래소는 직접 저장한 공식 앱이나 북마크로 여세요.",
            })

    if len(flags) >= 2:
        level, label = "high", "높음 — 전송·로그인·정보 공유를 중단하세요"
    elif flags:
        level, label = "caution", "주의 — 공식 채널에서 독립적으로 확인하세요"
    else:
        level, label = "unknown", "판단 보류 — 탐지되지 않았어도 안전이 보장되지는 않습니다"

    return {
        "risk_level": level,
        "risk_label_ko": label,
        "flags": flags,
        "safe_next_steps_ko": [
            "전송을 잠시 멈추세요.",
            "거래소는 링크가 아닌 공식 앱 또는 직접 저장한 북마크로 여세요.",
            "발신자·주소·요청 내용은 거래소 공식 고객지원 또는 공식 검증 기능에서 독립적으로 확인하세요.",
            "시드 문구, 비밀번호, 2FA/OTP 코드는 절대 공유하지 마세요.",
        ],
        "notice_ko": "이 결과는 로컬 규칙 기반 참고 안내이며, 악성 여부를 단정하거나 보안을 보장하지 않습니다. 입력은 저장하거나 외부로 전송하지 않습니다.",
    }


def render_page(*, result: dict[str, object] | None = None, error: str = "") -> str:
    """Render results without including the submitted message."""
    error_html = f'<p role="alert">{escape(error)}</p>' if error else ""
    result_html = ""
    if result is not None:
        flags = result["flags"]  # type: ignore[index]
        flag_items = "".join(
            f"<li><strong>{escape(item['title_ko'])}</strong>: {escape(item['detail_ko'])}</li>"
            for item in flags  # type: ignore[union-attr]
        ) or "<li>특정 위험 패턴을 찾지 못했습니다. 그래도 독립적인 공식 확인이 필요합니다.</li>"
        steps = "".join(f"<li>{escape(step)}</li>" for step in result["safe_next_steps_ko"])  # type: ignore[index]
        result_html = f"""
        <section class=\"result {escape(str(result['risk_level']))}\">
          <h2>{escape(str(result['risk_label_ko']))}</h2>
          <h3>감지된 신호</h3><ul>{flag_items}</ul>
          <h3>안전한 다음 단계</h3><ol>{steps}</ol>
          <p class=\"notice\">{escape(str(result['notice_ko']))}</p>
        </section>"""
    return f"""<!doctype html><html lang=\"ko\"><meta charset=\"utf-8\">
<title>전송 보안 가드 — 로컬 점검</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;line-height:1.6}}textarea{{width:100%;min-height:180px;box-sizing:border-box}}button{{padding:10px 16px}}.result{{margin-top:24px;padding:16px;border-radius:8px;background:#fff7e8}}.high{{background:#fff0f0}}.notice{{font-size:.9em;color:#555}}</style>
<h1>전송 보안 가드</h1><p>의심스러운 전송 메시지나 링크를 붙여 넣어 로컬 규칙으로 점검합니다. 실제 전송·로그인·링크 열기는 하지 않습니다.</p>
{error_html}
<form method=\"post\"><label for=\"message\">검사할 메시지 또는 링크</label>
<p id=\"input-limit\">{INPUT_LIMIT_KO}</p>
<textarea id=\"message\" name=\"message\" aria-describedby=\"input-limit\" autocomplete=\"off\" placeholder=\"여기에 붙여 넣으세요\"></textarea>
<p><button type=\"submit\">로컬에서 점검</button></p></form>{result_html}
"""


class SecurityGuardHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self._write(render_page())

    def do_POST(self) -> None:  # noqa: N802
        length = _valid_content_length(self.headers.get("Content-Length"))
        if length is None:
            try:
                oversized = int(self.headers.get("Content-Length", "")) > MAX_FORM_BODY_BYTES
            except ValueError:
                oversized = False
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if oversized else HTTPStatus.BAD_REQUEST
            error = INPUT_TOO_LONG_KO if oversized else INVALID_FORM_KO
            self._write(render_page(error=error), status)
            return
        body = self.rfile.read(length)
        try:
            if len(body) != length:
                raise ValueError("Incomplete body")
            fields = parse_qs(
                body.decode("utf-8"), keep_blank_values=True, strict_parsing=True,
                errors="strict", max_num_fields=1,
            )
            message = fields["message"][0].replace("\r\n", "\n").replace("\r", "\n")
        except (ValueError, KeyError):
            self._write(render_page(error=INVALID_FORM_KO), HTTPStatus.BAD_REQUEST)
            return
        if len(message) > MAX_MESSAGE_CHARS:
            self._write(render_page(error=INPUT_TOO_LONG_KO), HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        self._write(render_page(result=analyze_message(message)))

    def _write(self, page: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        data = page.encode("utf-8")
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, _format: str, *_args: object) -> None:
        """Avoid logging submitted messages to stdout."""


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only transfer message safety checker")
    parser.add_argument("--port", type=int, default=8084)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), SecurityGuardHandler)
    print(f"Local-only security guard: http://127.0.0.1:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
