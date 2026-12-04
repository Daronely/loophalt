"""Flask file-serving sinks (issue #487).

PATH001 must fire on send_file / send_from_directory with a
user-controlled path, and stay silent on a fixed literal path. Only
the second argument of send_from_directory is the user-controlled
filename — the first is the trusted base directory.
"""

from flask import Flask, request, send_file, send_from_directory

app = Flask(__name__)


@app.route("/dl")
def dl():
    p = request.args.get("f")
    return send_file(p)  # PATH001


@app.route("/dl2")
def dl2():
    f = request.args.get("f")
    return send_from_directory("/srv/files", f)  # PATH001


@app.route("/dl3")
def dl3():
    f = request.args.get("f")
    return send_from_directory("/srv/files", "../" + f)  # PATH002


@app.route("/dl4")
def dl4():
    d = request.args.get("d")
    # Silent: tainted base directory, fixed filename.
    return send_from_directory(d, "report.pdf")


@app.route("/ok")
def ok():
    # Silent: fixed literal path.
    return send_file("static/report.pdf")
