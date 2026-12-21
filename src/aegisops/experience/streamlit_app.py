"""Streamlit interface for AegisOps.

Talks strictly to the authenticated FastAPI backend. Never stores OAuth tokens,
never calls Google APIs or MCP directly, and never enforces approval client-side.
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
import streamlit as st

API_BASE_URL = os.getenv("AEGISOPS_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


def _api_request(
    method: str,
    path: str,
    *,
    token: str | None = None,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[bool, Any]:
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(base_url=API_BASE_URL, timeout=30.0) as client:
            resp = client.request(method, path, headers=headers, json=json_body, params=params)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            return False, f"HTTP {resp.status_code}: {detail}"
        return True, resp.json()
    except Exception as exc:
        return False, f"Backend unreachable: {exc}"


def _render_auth_screen() -> None:
    st.title("🛡️ AegisOps")
    st.caption("Human-approved, tool-using AI agent for Google Workspace")

    tab_login, tab_register = st.tabs(["Sign in", "Create account"])

    with tab_login:
        with st.form("login_form"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in", use_container_width=True)
        if submitted:
            ok, data = _api_request(
                "POST", "/auth/login", json_body={"email": email, "password": password}
            )
            if ok:
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.rerun()
            else:
                st.error(data)

    with tab_register:
        with st.form("register_form"):
            email = st.text_input("Email", key="reg_email")
            display_name = st.text_input("Display name")
            password = st.text_input("Password (min 8 chars)", type="password", key="reg_pw")
            timezone = st.text_input("Timezone (IANA)", value="UTC")
            submitted = st.form_submit_button("Register", use_container_width=True)
        if submitted:
            ok, data = _api_request(
                "POST",
                "/auth/register",
                json_body={
                    "email": email,
                    "display_name": display_name,
                    "password": password,
                    "timezone": timezone,
                },
            )
            if ok:
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.rerun()
            else:
                st.error(data)


def _proposal_widget_key(context: str, proposal: dict[str, Any], action: str) -> str:
    """Build a deterministic, globally unique Streamlit key scoped to UI context & version."""
    wf_id = proposal.get("workflow_id", "unknown")
    aid = proposal["action_id"]
    version = proposal.get("version", 1)
    return f"{context}_{wf_id}_{aid}_v{version}_{action}"


def _render_proposal_card(token: str, proposal: dict[str, Any], *, context: str) -> None:
    aid = proposal["action_id"]
    status = proposal["approval_status"]
    exec_status = proposal["execution_status"]
    label = (
        "📧 Gmail Draft" if proposal["action_type"] == "save_gmail_draft" else "📅 Calendar Event"
    )

    with st.container(border=True):
        cols = st.columns([3, 1, 1])
        cols[0].markdown(f"### {label} (v{proposal['version']})")
        cols[1].metric("Approval", status)
        cols[2].metric("Execution", exec_status)

        st.caption(
            f"Action ID: `{aid}` · Account: `{proposal['google_account_email']}` · "
            f"Expires: `{proposal['expires_at']}`"
        )
        st.caption(f"SHA-256: `{proposal['parameters_sha256']}`")
        st.caption(f"Idempotency key: `{proposal['idempotency_key']}`")

        st.markdown("**Exact proposed parameters:**")
        st.json(proposal["parameters"])

        if proposal.get("external_resource_id"):
            st.success(f"Created Workspace resource ID: `{proposal['external_resource_id']}`")
        if proposal.get("error_message"):
            st.error(proposal["error_message"])

        if status == "pending":
            c1, c2, c3 = st.columns(3)
            if c1.button(
                "✅ Approve & Execute",
                key=_proposal_widget_key(context, proposal, "approve_exec"),
                use_container_width=True,
            ):
                ok, res = _api_request(
                    "POST",
                    f"/approvals/{aid}/decision",
                    token=token,
                    json_body={
                        "decision": "approve",
                        "expected_parameters_sha256": proposal["parameters_sha256"],
                        "execute_on_approve": True,
                    },
                )
                if ok:
                    st.success("Approved and executed.")
                    st.rerun()
                else:
                    st.error(res)

            if c2.button(
                "👍 Approve Only",
                key=_proposal_widget_key(context, proposal, "approve"),
                use_container_width=True,
            ):
                ok, res = _api_request(
                    "POST",
                    f"/approvals/{aid}/decision",
                    token=token,
                    json_body={
                        "decision": "approve",
                        "expected_parameters_sha256": proposal["parameters_sha256"],
                        "execute_on_approve": False,
                    },
                )
                if ok:
                    st.success("Approved. Execute when ready.")
                    st.rerun()
                else:
                    st.error(res)

            if c3.button(
                "🛑 Reject",
                key=_proposal_widget_key(context, proposal, "reject"),
                use_container_width=True,
            ):
                ok, res = _api_request(
                    "POST",
                    f"/approvals/{aid}/decision",
                    token=token,
                    json_body={
                        "decision": "reject",
                        "expected_parameters_sha256": proposal["parameters_sha256"],
                    },
                )
                if ok:
                    st.warning("Proposal permanently rejected.")
                    st.rerun()
                else:
                    st.error(res)

            with st.expander("✏️ Edit parameters (creates a new version requiring fresh approval)"):
                edited_raw = st.text_area(
                    "Edited parameters (JSON)",
                    value=json.dumps(proposal["parameters"], indent=2),
                    height=180,
                    key=_proposal_widget_key(context, proposal, "edit_json"),
                )
                if st.button(
                    "Save new version",
                    key=_proposal_widget_key(context, proposal, "save_edit"),
                ):
                    try:
                        edited = json.loads(edited_raw)
                    except json.JSONDecodeError as exc:
                        st.error(f"Invalid JSON: {exc}")
                    else:
                        ok, res = _api_request(
                            "POST",
                            f"/approvals/{aid}/decision",
                            token=token,
                            json_body={
                                "decision": "edit",
                                "edited_parameters": edited,
                                "expected_parameters_sha256": proposal["parameters_sha256"],
                            },
                        )
                        if ok:
                            st.info(
                                f"Created version {res['version']} (`{res['action_id']}`). "
                                "Previous version superseded."
                            )
                            st.rerun()
                        else:
                            st.error(res)

        elif status == "approved" and exec_status == "not_started":
            if st.button(
                "🚀 Execute approved action",
                key=_proposal_widget_key(context, proposal, "exec"),
            ):
                ok, res = _api_request(
                    "POST",
                    f"/approvals/{aid}/execute",
                    token=token,
                    params={"expected_parameters_sha256": proposal["parameters_sha256"]},
                )
                if ok:
                    st.success("Action executed.")
                    st.rerun()
                else:
                    st.error(res)


def main() -> None:
    st.set_page_config(page_title="AegisOps", page_icon="🛡️", layout="wide")

    token = st.session_state.get("token")
    if not token:
        _render_auth_screen()
        return

    user = st.session_state.get("user", {})

    with st.sidebar:
        st.title("🛡️ AegisOps")
        st.write(f"Signed in as **{user.get('display_name') or user.get('email')}**")
        st.caption(f"Email: `{user.get('email')}`")
        st.caption(f"Timezone: `{user.get('timezone', 'UTC')}`")

        st.divider()
        st.subheader("Google Workspace")
        ok_ws, ws_data = _api_request("GET", "/workspace/status", token=token)
        if ok_ws and ws_data.get("connected"):
            st.success(f"Connected: {ws_data['google_email']}")
            if st.button("Disconnect Google"):
                ok_d, res_d = _api_request("DELETE", "/workspace/disconnect", token=token)
                if ok_d:
                    st.rerun()
                else:
                    st.error(res_d)
        else:
            st.info("Not connected (mock mode uses signed-in email)")
            if st.button("Connect Google Workspace"):
                ok_o, res_o = _api_request("GET", "/workspace/oauth/start", token=token)
                if ok_o:
                    st.markdown(f"[Authorize with Google]({res_o['authorization_url']})")
                else:
                    st.warning(res_o)

        st.divider()
        if st.button("Sign out", use_container_width=True):
            _api_request("POST", "/auth/logout", token=token)
            st.session_state.clear()
            st.rerun()

    tab_task, tab_pending, tab_history, tab_audit = st.tabs(
        ["Submit Task", "Pending Approvals", "Workflows", "Audit Log"]
    )

    with tab_task:
        st.subheader("Submit a Workspace Task")
        with st.form("task_form"):
            request_text = st.text_area(
                "What would you like AegisOps to prepare?",
                value=(
                    "Read the pending meeting information from my Google Sheet, find the "
                    "relevant Gmail context, check my Calendar availability, prepare "
                    "appropriate email drafts, and propose suitable meeting events."
                ),
                height=120,
            )
            col1, col2 = st.columns(2)
            spreadsheet_id = col1.text_input("Spreadsheet ID or URL (optional)")
            sheet_range = col2.text_input("Sheet range", value="A1:Z50")
            col3, col4 = st.columns(2)
            gmail_query = col3.text_input("Gmail search query (optional)")
            conversation_id = col4.text_input("Conversation ID", value="default")
            submit = st.form_submit_button("Plan & Prepare Proposals", use_container_width=True)

        if submit:
            ok, data = _api_request(
                "POST",
                "/workflows",
                token=token,
                json_body={
                    "request_text": request_text,
                    "conversation_id": conversation_id,
                    "spreadsheet_id": spreadsheet_id or None,
                    "sheet_range": sheet_range or "A1:Z50",
                    "gmail_query": gmail_query or None,
                },
            )
            if ok:
                st.success(f"Workflow `{data['workflow_id']}` status: **{data['status']}**")
                st.write(data.get("final_response", ""))
                retrieval_errors = (data.get("context") or {}).get("retrieval_errors") or []
                if retrieval_errors:
                    st.error(
                        "One or more Workspace context reads failed (not empty results): "
                        + ", ".join(retrieval_errors)
                    )
                warnings = (data.get("context") or {}).get("untrusted_warnings") or []
                if warnings:
                    st.warning(
                        "Prompt-injection patterns detected and ignored in Workspace data: "
                        f"{warnings}"
                    )
                for prop in data.get("proposals") or []:
                    _render_proposal_card(token, prop, context="task")
            else:
                st.error(data)

    with tab_pending:
        st.subheader("Pending Human Approvals")
        ok, pending = _api_request("GET", "/approvals/pending", token=token)
        if not ok:
            st.error(pending)
        elif not pending:
            st.info("No pending proposals.")
        else:
            for prop in pending:
                _render_proposal_card(token, prop, context="pending")

    with tab_history:
        st.subheader("Recent Workflows")
        ok, workflows = _api_request("GET", "/workflows", token=token)
        if not ok:
            st.error(workflows)
        elif not workflows:
            st.info("No workflows yet.")
        else:
            for wf in workflows:
                with st.expander(
                    f"`{wf['workflow_id']}` — **{wf['status']}** — {wf['request_text'][:80]}"
                ):
                    st.write(wf.get("final_response", ""))
                    st.caption(
                        f"LLM calls: {wf.get('llm_calls', 0)} · "
                        f"Latency (ms): {wf.get('latency_ms', {})}"
                    )
                    ctx = wf.get("context") or {}
                    if ctx.get("retrieval_errors"):
                        st.error("Context retrieval errors: " + ", ".join(ctx["retrieval_errors"]))
                    if ctx.get("untrusted_warnings"):
                        st.warning(f"Untrusted data warnings: {ctx['untrusted_warnings']}")
                    with st.expander("Retrieved context (untrusted external data)"):
                        st.json(ctx)
                    for prop in wf.get("proposals") or []:
                        _render_proposal_card(token, prop, context="history")

    with tab_audit:
        st.subheader("Redacted Audit History")
        ok, events = _api_request("GET", "/audit", token=token, params={"limit": 100})
        if not ok:
            st.error(events)
        elif not events:
            st.info("No audit records yet.")
        else:
            st.dataframe(events, use_container_width=True)


if __name__ == "__main__":
    main()
