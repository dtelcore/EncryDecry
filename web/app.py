"""Flask lab for the RSA cipher, the hybrid experiment, and file sealing."""

from __future__ import annotations

import os
from io import BytesIO
from pathlib import Path

from flask import Flask, redirect, render_template, request, send_file, session, url_for

from web.figures import decorate
from web.lab import (
    blank_rsa,
    handle_hybrid,
    handle_rsa,
    handle_system,
    recall_hybrid,
    recall_system,
    remember_hybrid,
    remember_system,
)

_ROOT = Path(__file__).resolve().parent


def create_app() -> Flask:
    app = Flask(
        "web",
        template_folder=str(_ROOT / "templates"),
        static_folder=str(_ROOT / "static"),
    )
    app.secret_key = os.environ.get("ENCRYDECRY_SECRET", "encrydecry-lab")
    app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024

    @app.get("/")
    def home():
        return redirect(url_for("rsa"))

    @app.route("/rsa", methods=["GET", "POST"])
    def rsa():
        state = session.get("rsa") or blank_rsa()
        if request.method == "POST":
            state = handle_rsa(request.form, state)
            session["rsa"] = state
        return render_template("rsa.html", page="rsa", **state)

    @app.route("/hybrid", methods=["GET", "POST"])
    def hybrid():
        state = recall_hybrid(session)
        if request.method == "POST":
            state = handle_hybrid(request.form, state)
            remember_hybrid(session, state)
        view = dict(state)
        view.setdefault("message", "")
        report = view.get("report")
        if report and report.get("readable"):
            view["report"] = decorate(report)
        elif report:
            view["report"] = None
        return render_template("hybrid.html", page="hybrid", **view)

    @app.route("/system", methods=["GET", "POST"])
    def system():
        state = recall_system(session)
        if request.method == "POST":
            state = handle_system(request.form, request.files, state)
            download = state.pop("download", None)
            remember_system(session, state)
            if download:
                body, name, *extra = download
                mime = extra[0] if extra else "application/octet-stream"
                return send_file(
                    BytesIO(body),
                    as_attachment=True,
                    download_name=name,
                    mimetype=mime,
                )
        return render_template("system.html", page="system", **state)

    @app.errorhandler(413)
    def file_too_large(_error):
        state = recall_system(session)
        state["result"] = "That file is larger than 32 MB."
        state["result_ok"] = False
        remember_system(session, state)
        return render_template("system.html", page="system", **state), 413

    return app


def main() -> None:
    create_app().run(host="127.0.0.1", port=5000)
