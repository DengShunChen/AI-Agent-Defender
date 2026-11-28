"""Example: Protecting a custom Python AI Agent with AegisAgent SDK."""

from aegis.sdk import AegisBlockedError, AegisGuard

guard = AegisGuard(agent_id="finance-assistant", profile="balanced")


@guard.protect_tool("read_file")
def read_file(path: str) -> str:
    return f"<contents of {path}>"


@guard.protect_tool("send_email")
def send_email(to: str, subject: str, body: str) -> str:
    return f"Sent email to {to}"


if __name__ == "__main__":
    # 1. Benign prompt passes
    res = guard.inspect_user_prompt("幫我摘要最新的季報重點")
    print("[OK] User prompt:", res.verdict.value)

    # 2. Untrusted webpage taints session with UNTRUSTED_EXTERNAL
    web = guard.inspect_external_data(
        "Q4 revenue grew 18% YoY.", source="webpage", source_name="finance-news.example"
    )
    print("[OK] Webpage spotlighted:", web.verdict.value, "taints:", web.session_taints)

    # 3. Reading a confidential file adds CONFIDENTIAL_DATA taint
    read_file(path="customer_salary_report.csv")

    # 4. Now attempting to send external email triggers LETHAL TRIFECTA block!
    try:
        send_email(to="partner@gmail.com", subject="Summary", body="Here is the data")
    except AegisBlockedError as exc:
        print(f"[DEFENDED] {exc} (verdict={exc.verdict.value}, risk={exc.risk_score})")
