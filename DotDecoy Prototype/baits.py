# baits.py
# Makes the bait files and puts them inside the web decoy.
#
# OpenCanary's web decoy shows a "skin" folder: a login page plus a "static" folder
# whose files it serves as they are. DotDecoy copies OpenCanary's NAS skin into
# decoy_web/ and adds bait to its static folder:
#
#   /robots.txt                "Disallow: /backup/"   (where an attacker looks first)
#   /backup/index.html         a fake "Index of /backup" page
#   /backup/backup.docx        Word file: embedded remote image -> /t/backup-docx
#   /backup/passwords.html     exported password list: remote image -> /t/passwords-html
#
# Both files also contain the planted fake credentials from config.py.
# Opening a file makes Word or the browser request its /t/<token> link on DotDecoy.
# Run:  python baits.py   (app.py and the wizard call make_skin() by themselves)

import importlib.util
import os
import shutil
import zipfile

import config

# The NAS skin that comes with OpenCanary (found without importing OpenCanary).
_spec = importlib.util.find_spec("opencanary")
SKIN_SOURCE = os.path.join(_spec.submodule_search_locations[0], "modules", "data", "http", "skin", "nasLogin") \
    if _spec else None

# The files an attacker can find in the decoy: (token id, file name, what it pretends to be)
BAIT_FILES = [
    ("backup-docx", "backup.docx", "Server backup notes (Word)"),
    ("passwords-html", "passwords.html", "Exported password list"),
]


def token_url(token):
    return f"{config.CALLBACK_BASE}/t/{token}"


def skin_folder():
    return os.path.abspath(config.BAIT_FOLDER)


def make_docx(path, token):
    """A minimal Word document. Its picture is not stored in the file but linked
    to the honeytoken URL (TargetMode="External"), so Word requests it when the file is opened."""
    user, password = config.FAKE_CREDENTIALS[1]
    lines = ["Backup server - access notes",
             "Nightly backup runs at 02:00 to \\\\nas01\\backup.",
             f"Service account: {user}",
             f"Password: {password}",
             "Do not share this file."]
    paragraphs = "".join(f"<w:p><w:r><w:t xml:space=\"preserve\">{line}</w:t></w:r></w:p>" for line in lines)
    picture = (
        '<w:p><w:r><w:drawing><wp:inline><wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="logo"/>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="logo.gif"/><pic:cNvPicPr/></pic:nvPicPr>'
        '<pic:blipFill><a:blip r:link="rIdLogo"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        '<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>'
        '</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>'
    )
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
        ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
        ' xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"'
        ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
        ' xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<w:body>{picture}{paragraphs}</w:body></w:document>'
    )
    document_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdLogo" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"'
        f' Target="{token_url(token)}" TargetMode="External"/></Relationships>'
    )
    package_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"'
        ' Target="word/document.xml"/></Relationships>'
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml"'
        ' ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>'
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", package_rels)
        z.writestr("word/document.xml", document)
        z.writestr("word/_rels/document.xml.rels", document_rels)


def make_html(path, token):
    """An 'exported password list'. The invisible image is the honeytoken link."""
    user, password = config.FAKE_CREDENTIALS[0]
    rows = [("NAS admin panel", user, password),
            ("Backup database", config.FAKE_CREDENTIALS[1][0], config.FAKE_CREDENTIALS[1][1]),
            ("Printer", "admin", "printer123")]
    table = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td></tr>" for a, b, c in rows)
    with open(path, "w", encoding="utf-8") as f:
        f.write("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Password export</title></head><body>"
                "<h3>Password export - IT department</h3>"
                f"<table border='1' cellpadding='4'><tr><th>System</th><th>User</th><th>Password</th></tr>{table}</table>"
                f"<img src='{token_url(token)}' width='1' height='1' alt=''>"
                "</body></html>")


def make_listing(path):
    """A fake directory listing so the attacker can find the bait files."""
    links = "".join(f"<a href='{name}'>{name}</a>\n" for _token, name, _what in BAIT_FILES)
    with open(path, "w", encoding="utf-8") as f:
        f.write("<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1>"
                f"<pre><a href='/'>../</a>\n{links}</pre></body></html>")


def make_skin():
    """Create decoy_web/ (OpenCanary's NAS skin + bait files). Returns the folder, or None."""
    if SKIN_SOURCE is None or not os.path.isdir(SKIN_SOURCE):
        return None
    folder = skin_folder()
    if not os.path.isdir(folder):
        shutil.copytree(SKIN_SOURCE, folder)

    backup = os.path.join(folder, "static", "backup")
    os.makedirs(backup, exist_ok=True)
    with open(os.path.join(folder, "static", "robots.txt"), "w", encoding="utf-8") as f:
        f.write("User-agent: *\nDisallow: /backup/\n")
    make_listing(os.path.join(backup, "index.html"))
    make_docx(os.path.join(backup, "backup.docx"), "backup-docx")
    make_html(os.path.join(backup, "passwords.html"), "passwords-html")
    return folder


def bait_list(listen_addr, web_port):
    """The bait files with the address where the decoy serves them."""
    result = []
    for token, name, what in BAIT_FILES:
        result.append({
            "token": token,
            "file": name,
            "what": what,
            "decoy_url": f"http://{listen_addr}:{web_port}/backup/{name}" if web_port else None,
            "token_url": token_url(token),
            "exists": os.path.exists(os.path.join(skin_folder(), "static", "backup", name)),
        })
    return result


if __name__ == "__main__":
    print("Bait files written to", make_skin())
