"""Work out how to run a project folder, so nobody has to write stratus.yaml.

`detect_project(folder)` reads the files and returns a plan, for example:

    {"name": "calculator", "runtime": "python", "framework": "Python web server (standard library)",
     "kind": "Python app", "entry": "app.py", "start": "python3 app.py", "build": "",
     "database": "schema.sql", "languages": {"Python": 1, "SQL": 1, "HTML": 1},
     "port_handling": "uses the port Stratus gives it", "confidence": "high",
     "reasons": ["app.py is the usual entry point"], "problems": [], "notes": [],
     "summary": "Detected: Python app, will run python3 app.py, database from schema.sql"}

What is recognised:

* `stratus.yaml` always wins (the old way still works);
* Node.js: package.json (its "start" script, its "main", or server.js /
  index.js / app.js); Express is named when it is a dependency. A package.json
  with only a "build" script (React/Vite) is built and its dist/ served;
* Java: a file with `public static void main`, a single file or a src/ tree;
  a Maven pom.xml without dependencies is compiled with javac directly;
* Python: app.py / main.py / server.py / manage.py, else the file with
  `if __name__ == "__main__"`; Flask, FastAPI and Django are recognised;
* a static website: index.html at the top or in public/, dist/, build/,
  docs/ or site/;
* SQL: a `.sql` file (schema.sql / init.sql first) becomes a SQLite
  database, passed to the app as DATABASE_PATH / DATABASE_URL.

A README that says how to run it ("python server.py", "node app.js") is used
as a hint. A project inside a single subfolder is looked into. When a folder
holds several apps, `find_candidates` lists them so the person can pick one.
`$PORT` in a command becomes the port the host gives the project.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

PYTHON_ENTRIES = ("app.py", "main.py", "server.py", "run.py", "wsgi.py", "manage.py")
NODE_ENTRIES = ("server.js", "index.js", "app.js", "main.js")
SQL_FIRST = ("schema.sql", "init.sql", "database.sql", "db.sql")
STATIC_DIRS = ("", "public", "dist", "build", "docs", "site", "www")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "build", "dist", "data", "target", ".idea", ".vscode"}
LANGUAGES = {".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".ts": "TypeScript",
             ".jsx": "JavaScript", ".tsx": "TypeScript", ".html": "HTML", ".htm": "HTML", ".css": "CSS",
             ".java": "Java", ".sql": "SQL", ".json": "JSON", ".php": "PHP", ".rb": "Ruby", ".go": "Go",
             ".cs": "C#", ".cpp": "C++", ".c": "C", ".rs": "Rust", ".kt": "Kotlin"}
UNSUPPORTED = {"PHP", "Ruby", "Go", "C#", "C++", "C", "Rust", "Kotlin"}
SUPPORTED_CODE = {"Python", "JavaScript", "TypeScript", "Java"}
SUPPORTED_TEXT = "Stratus runs websites, Python, Node.js and Java."
# Files that give a language away even when there is little code.
MARKERS = {"go.mod": "Go", "Cargo.toml": "Rust", "Gemfile": "Ruby", "composer.json": "PHP",
           "CMakeLists.txt": "C/C++"}
# What a person calls each unsupported language in the rejection message.
FAMILY = {"Go": "Go", "Rust": "Rust", "Ruby": "Ruby", "PHP": "PHP", "C": "C/C++", "C++": "C/C++",
          "C#": ".NET (C#)", "Kotlin": "Kotlin"}
EXTRA_UNSUPPORTED = {".h": "C", ".hpp": "C++", ".cc": "C++", ".cxx": "C++", ".fs": "C#", ".vb": "C#",
                     ".csproj": "C#", ".sln": "C#", ".swift": "Swift", ".dart": "Dart", ".lua": "Lua", ".pl": "Perl"}

# Python packages whose import name differs from the name pip installs.
IMPORT_TO_PIP = {"PIL": "pillow", "cv2": "opencv-python", "yaml": "pyyaml", "sklearn": "scikit-learn",
                 "bs4": "beautifulsoup4", "dotenv": "python-dotenv", "dateutil": "python-dateutil",
                 "jwt": "pyjwt", "serial": "pyserial", "Crypto": "pycryptodome", "MySQLdb": "mysqlclient",
                 "psycopg2": "psycopg2-binary", "attr": "attrs", "google.protobuf": "protobuf",
                 "flask_sqlalchemy": "flask-sqlalchemy", "flask_cors": "flask-cors", "skimage": "scikit-image"}
# Python modules that open a window: a server has no screen to show them on.
DESKTOP_ONLY = {"tkinter": "Tkinter", "pygame": "Pygame", "PyQt5": "PyQt", "PyQt6": "PyQt", "turtle": "turtle graphics"}
NODE_BUILTINS = {"assert", "buffer", "child_process", "cluster", "crypto", "dgram", "dns", "events", "fs", "http",
                 "http2", "https", "net", "os", "path", "perf_hooks", "process", "querystring", "readline", "stream",
                 "string_decoder", "timers", "tls", "tty", "url", "util", "v8", "vm", "worker_threads", "zlib"}


def _files(folder: Path, pattern: str, limit: int = 400, skip: set[str] = SKIP_DIRS) -> list[Path]:
    found = []
    for path in folder.rglob(pattern):
        if any(part in skip for part in path.relative_to(folder).parts[:-1]): continue
        if path.is_file(): found.append(path)
        if len(found) >= limit: break
    return sorted(found, key=lambda item: (len(item.relative_to(folder).parts), str(item)))


def _read(path: Path, size: int = 200_000) -> str:
    try: return path.read_text(encoding="utf-8", errors="replace")[:size]
    except OSError: return ""


def read_manifest(folder: Path) -> dict | None:
    manifest = folder / "stratus.yaml"
    if not manifest.is_file(): return None
    fields: dict[str, str] = {}
    for raw in _read(manifest).splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or ":" not in raw: continue
        key, value = raw.split(":", 1)
        fields[key.strip()] = value.strip().strip("\"'")
    return fields


def languages(folder: Path) -> dict[str, int]:
    """File counts per language, most first."""
    counts: dict[str, int] = {}
    for path in _files(folder, "*", limit=3000):
        name = LANGUAGES.get(path.suffix.lower())
        if name: counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: -item[1]))


def find_database(folder: Path) -> str:
    """The SQL file to build the project's database from, relative to the folder."""
    scripts = _files(folder, "*.sql", limit=50)
    if not scripts: return ""
    for wanted in SQL_FIRST:
        for script in scripts:
            if script.name.lower() == wanted: return script.relative_to(folder).as_posix()
    return scripts[0].relative_to(folder).as_posix()


def readme_hint(folder: Path) -> str:
    """A run command a README mentions, such as "python server.py" or "node app.js"."""
    for name in ("README.md", "README.txt", "README", "readme.md"):
        text = _read(folder / name, 50_000)
        found = re.search(r"\b(python3?|node|npm start|java)\s+([\w./\\-]+\.(?:py|js|java))?", text)
        if found and (found.group(2) or found.group(1) == "npm start"):
            return found.group(0).strip()
    return ""


SOURCE_TREES = {"src", "source", "sources"}


def project_root(folder: Path) -> Path:
    """A project that sits inside one subfolder (as unzipping often leaves it) is looked into."""
    current = folder
    for _ in range(3):
        entries = [item for item in current.iterdir() if not item.name.startswith(".") and item.name not in {"__MACOSX"}]
        folders = [item for item in entries if item.is_dir()]
        files = [item for item in entries if item.is_file() and (item.suffix.lower() in LANGUAGES or item.name in
                 {"pom.xml", "build.gradle", "requirements.txt", "Procfile", "stratus.yaml"})]
        # A lone src/ is the project's own source tree (java-unit-converter/src/Main.java),
        # not a wrapper: the plan's commands run from the folder that holds it,
        # so looking inside would give `javac Main.java` where the file is src/Main.java.
        if (len(folders) == 1 and not files and not (current / "stratus.yaml").exists()
                and folders[0].name.lower() not in SOURCE_TREES): current = folders[0]
        else: break
    return current


# ------------------------------------------------------------------ what can't run

def unsupported_reason(folder: Path) -> str:
    """Why this folder can't run on Stratus at all, or "" when it might.

    A folder is refused when it is empty, or when most of its code is in a
    language Stratus does not run (Go, Rust, C/C++, PHP, Ruby, .NET, ...).
    """
    files = _files(folder, "*", limit=3000)
    if not files: return "This folder is empty: there is nothing to run."
    counts: dict[str, int] = {}
    for path in files:
        language = LANGUAGES.get(path.suffix.lower()) or EXTRA_UNSUPPORTED.get(path.suffix.lower())
        if path.name in MARKERS: language = MARKERS[path.name]
        if language: counts[language] = counts.get(language, 0) + 1
    supported = sum(count for language, count in counts.items() if language in SUPPORTED_CODE)
    others = {language: count for language, count in counts.items()
              if language not in SUPPORTED_CODE and language not in {"HTML", "CSS", "JSON", "SQL"}}
    if others and sum(others.values()) > supported:
        language = max(others, key=others.get)
        return f"{FAMILY.get(language, language)} projects aren't supported. {SUPPORTED_TEXT}"
    return ""


# ------------------------------------------------------------------ dependencies

def _local_modules(folder: Path) -> set[str]:
    names = {path.stem for path in _files(folder, "*.py", limit=2000)}
    names |= {path.parent.name for path in _files(folder, "__init__.py", limit=500)}
    return names | {item.name for item in folder.iterdir() if item.is_dir()}


def python_imports(folder: Path) -> list[str]:
    """Top-level modules the project's .py files import that are not part of Python or the project."""
    import sys
    stdlib = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}
    local = _local_modules(folder)
    found: list[str] = []
    for path in _files(folder, "*.py", limit=500):
        for match in re.finditer(r"^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import|import[ \t]+([\w., \t]+))", _read(path), re.M):
            names = [match.group(1)] if match.group(1) else [part.strip().split(" ")[0] for part in match.group(2).split(",")]
            for name in names:
                if not name or name.startswith("."): continue
                dotted = name if name in IMPORT_TO_PIP else name.split(".")[0]
                top = dotted.split(".")[0]
                if top in stdlib or top in local or dotted in found: continue
                found.append(dotted)
    return found


def requirement_names(text: str) -> list[str]:
    """The package names in a requirements.txt (without versions, options or comments)."""
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"): continue
        names.append(re.split(r"[<>=!~;\[ ]", line, maxsplit=1)[0])
    return [name for name in names if name]


def pyproject_dependencies(folder: Path) -> list[str]:
    text = _read(folder / "pyproject.toml")
    found = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.S | re.M)
    return requirement_names("\n".join(re.findall(r"[\"']([^\"']+)[\"']", found.group(1)))) if found else []


def node_requires(folder: Path) -> list[str]:
    """Packages the .js files require/import that are not built into Node.js or part of the project."""
    found: list[str] = []
    for path in _files(folder, "*.js", limit=500) + _files(folder, "*.mjs", limit=200):
        for match in re.finditer(r"""(?:require\(\s*|from\s+|import\s+)['"]([^'"]+)['"]""", _read(path)):
            name = match.group(1)
            if name.startswith((".", "/", "node:")): continue
            name = "/".join(name.split("/")[:2]) if name.startswith("@") else name.split("/")[0]
            if name in NODE_BUILTINS or name in found: continue
            found.append(name)
    return found


JAVA_BUILTIN = ("java.", "javax.", "jdk.", "sun.", "com.sun.", "org.w3c.", "org.xml.")


def java_libraries(folder: Path) -> tuple[list[str], list[str]]:
    """(jar files the project brings, packages it imports that nothing provides)."""
    jars = [path.relative_to(folder).as_posix() for path in _files(folder, "*.jar", limit=100)]
    own = set()
    sources = _files(folder, "*.java", limit=300, skip=SKIP_DIRS - {"build"} | {"target"})
    for path in sources:
        found = re.search(r"^\s*package\s+([\w.]+)\s*;", _read(path), re.M)
        if found: own.add(found.group(1))
    missing: list[str] = []
    for path in sources:
        for match in re.finditer(r"^\s*import\s+(?:static\s+)?([\w.]+)\s*;", _read(path), re.M):
            name = match.group(1)
            if name.startswith(JAVA_BUILTIN) or any(name == package or name.startswith(package + ".") for package in own): continue
            package = ".".join(name.split(".")[:3])
            if package not in missing: missing.append(package)
    return jars, ([] if jars else missing)


def dependencies(folder: Path, runtime: str) -> dict:
    """What the project needs installed before it can run, and where that list came from.

    {"tool": "pip" | "npm" | "jdk" | "", "packages": [...], "source": "requirements.txt" | ...}
    """
    folder = Path(folder)
    if runtime == "python":
        if (folder / "requirements.txt").is_file():
            return {"tool": "pip", "packages": requirement_names(_read(folder / "requirements.txt")), "source": "requirements.txt"}
        if pyproject_dependencies(folder):
            return {"tool": "pip", "packages": pyproject_dependencies(folder), "source": "pyproject.toml"}
        packages = []
        for name in python_imports(folder):
            if name in DESKTOP_ONLY: continue
            package = IMPORT_TO_PIP.get(name, IMPORT_TO_PIP.get(name.split(".")[0], name.split(".")[0]))
            if package not in packages: packages.append(package)
        return {"tool": "pip", "packages": packages, "source": "imports in the code" if packages else ""}
    if runtime == "node":
        if (folder / "package.json").is_file():
            try: data = json.loads(_read(folder / "package.json") or "{}")
            except ValueError: data = {}
            listed = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
            return {"tool": "npm", "packages": list(listed), "source": "package.json",
                    "install": [f"{name}@{version}" if version else name for name, version in listed.items()]}
        packages = node_requires(folder)
        return {"tool": "npm", "packages": packages, "source": "require() in the code" if packages else ""}
    if runtime == "java":
        jars, _ = java_libraries(folder)
        return {"tool": "jdk", "packages": ["JDK (javac + java)"] + jars, "source": "Java"}
    return {"tool": "", "packages": [], "source": ""}


def dependency_line(found: dict) -> str:
    packages = found.get("packages") or []
    if not packages: return "none"
    if found.get("tool") == "jdk": return ", ".join(packages)
    return f"{len(packages)} from {found.get('source')}: " + ", ".join(packages[:12]) + (" …" if len(packages) > 12 else "")


def _stdlib_imports(folder: Path) -> list[str]:
    """Window toolkits that ship with Python (tkinter, turtle) are not in python_imports."""
    found = []
    for path in _files(folder, "*.py", limit=500):
        for name in ("tkinter", "turtle"):
            if re.search(rf"^\s*(?:import|from)\s+{name}\b", _read(path), re.M) and name not in found: found.append(name)
    return found


# ------------------------------------------------------------------ finders

def _python_plan(folder: Path, hint: str) -> dict | None:
    entries = [folder / name for name in PYTHON_ENTRIES if (folder / name).is_file()]
    reason = "" if not entries else f"{entries[0].name} is the usual entry point"
    if hint.startswith("python") and len(hint.split()) > 1 and (folder / hint.split()[1]).is_file():
        entries = [folder / hint.split()[1]]; reason = f"the README says to run {hint}"
    if not entries:
        mains = [path for path in _files(folder, "*.py", limit=200) if "__name__" in _read(path) and "__main__" in _read(path)]
        if mains:
            entries = [mains[0]]; reason = f"{mains[0].relative_to(folder).as_posix()} has if __name__ == \"__main__\""
    if not entries:
        candidates = [path for path in folder.glob("*.py") if path.is_file()]
        if len(candidates) == 1: entries, reason = candidates, f"{candidates[0].name} is the only Python file"
    if not entries: return None
    entry = entries[0]
    source = _read(entry)
    requirements = _read(folder / "requirements.txt").lower()
    relative = entry.relative_to(folder).as_posix()
    module = relative[:-3].replace("/", ".")
    reads_port = "PORT" in source
    port = "uses the port Stratus gives it" if reads_port else "should use the port Stratus gives it (PORT)"
    if entry.name == "manage.py" or "django" in requirements:
        return {"framework": "Django", "kind": "Python Django app", "entry": relative, "reason": reason,
                "start": "python3 manage.py runserver 0.0.0.0:$PORT --noreload", "port_handling": "set by Stratus"}
    if "fastapi" in source.lower() or "fastapi" in requirements:
        found = re.search(r"^(\w+)\s*=\s*FastAPI\(", source, re.M)
        if reads_port and "uvicorn.run" in source:
            return {"framework": "FastAPI", "kind": "Python FastAPI app", "entry": relative, "reason": reason,
                    "start": f"python3 {relative}", "port_handling": port}
        return {"framework": "FastAPI", "kind": "Python FastAPI app", "entry": relative, "reason": reason,
                "start": f"python3 -m uvicorn {module}:{found.group(1) if found else 'app'} --host 0.0.0.0 --port $PORT",
                "needs": ["uvicorn"], "port_handling": "set by Stratus"}
    if "flask" in source.lower() or "flask" in requirements:
        if reads_port and ".run(" in source:
            return {"framework": "Flask", "kind": "Python Flask app", "entry": relative, "reason": reason,
                    "start": f"python3 {relative}", "port_handling": port}
        found = re.search(r"^(\w+)\s*=\s*Flask\(", source, re.M)
        app = f"{module}:{found.group(1)}" if found else module
        return {"framework": "Flask", "kind": "Python Flask app", "entry": relative, "reason": reason,
                "start": f"python3 -m flask --app {app} run --host 0.0.0.0 --port $PORT",
                "port_handling": "set by Stratus"}
    framework = "Python web server (standard library)" if "http.server" in source else "Python program"
    plan = {"framework": framework, "kind": "Python app", "entry": relative, "reason": reason,
            "start": f"python3 {relative}", "port_handling": port}
    if not reads_port: plan["note"] = f"{relative} should use the port Stratus gives it (the PORT setting)"
    return plan


def _node_plan(folder: Path, hint: str) -> dict | None:
    package = folder / "package.json"
    data = {}
    if package.is_file():
        try: data = json.loads(_read(package) or "{}")
        except ValueError: data = {}
    dependencies = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
    framework = "Express" if "express" in dependencies else ("React/Vite" if {"vite", "react-scripts"} & set(dependencies)
                                                             else "Node.js (no framework)")
    scripts = data.get("scripts") or {}
    port = "uses the port Stratus gives it"
    if package.is_file():
        if scripts.get("start"):
            return {"framework": framework, "kind": "Node.js app", "entry": "package.json \"start\" script",
                    "reason": "package.json has a start script", "start": "npm start", "port_handling": port}
        if scripts.get("build"):
            # A front end that builds to static files (React, Vite, ...).
            return {"framework": framework, "kind": "Built website", "entry": "package.json \"build\" script",
                    "reason": "package.json builds a website", "build": "npm run build",
                    "start": "python3 -m http.server $PORT --bind 0.0.0.0 --directory dist",
                    "port_handling": "served by Stratus", "runtime": "node"}
        main = data.get("main")
        if main and (folder / main).is_file():
            return {"framework": framework, "kind": "Node.js app", "entry": main, "reason": "package.json names its main file",
                    "start": f"node {main}", "port_handling": port}
    if hint.startswith("node") and len(hint.split()) > 1 and (folder / hint.split()[1]).is_file():
        return {"framework": framework, "kind": "Node.js app", "entry": hint.split()[1],
                "reason": f"the README says to run {hint}", "start": hint, "port_handling": port}
    for name in NODE_ENTRIES:
        if (folder / name).is_file():
            return {"framework": framework, "kind": "Node.js app", "entry": name, "reason": f"{name} is the usual entry point",
                    "start": f"node {name}", "port_handling": port}
    return None


def _java_plan(folder: Path, hint: str) -> dict | None:
    pom = folder / "pom.xml"
    if pom.is_file() and "<dependency>" in _read(pom):
        return {"framework": "Maven project", "kind": "Java program", "entry": "pom.xml", "reason": "pom.xml found",
                "start": "mvn package", "problem": "this Maven project downloads libraries from the internet; it can't be built offline"}
    sources = _files(folder, "*.java", limit=300, skip=SKIP_DIRS - {"build"} | {"target"})
    if not sources: return None
    main_file = next((path for path in sources if "public static void main" in _read(path)), None)
    if not main_file:
        return {"framework": "Java", "kind": "Java program", "entry": "", "reason": ".java files found",
                "problem": "no class with public static void main was found"}
    text = _read(main_file)
    package = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
    main_class = (package.group(1) + "." if package else "") + main_file.stem
    files = " ".join(f'"{path.relative_to(folder).as_posix()}"' for path in sources)
    jars, _ = java_libraries(folder)
    classpath = ":".join(jars)
    layout = "Maven-style src/ tree" if pom.is_file() or "src" in main_file.relative_to(folder).parts else (
        "single file" if len(sources) == 1 else "several files")
    return {"framework": f"Java ({layout})", "kind": "Java program", "entry": main_file.relative_to(folder).as_posix(),
            "reason": f"{main_file.name} has public static void main",
            "build": f"javac -d build {'-cp ' + classpath + ' ' if jars else ''}{files}",
            "start": f"java -cp build{':' + classpath if jars else ''} {main_class}", "port_handling": "uses the port Stratus gives it"}


def _static_plan(folder: Path, hint: str) -> dict | None:
    for directory in STATIC_DIRS:
        page = (folder / directory / "index.html") if directory else (folder / "index.html")
        if page.is_file():
            served = f" --directory {directory}" if directory else ""
            return {"framework": "Static website", "kind": "Static website",
                    "entry": (f"{directory}/index.html" if directory else "index.html"),
                    "reason": f"{'index.html' if not directory else directory + '/index.html'} found",
                    "start": f"python3 -m http.server $PORT --bind 0.0.0.0{served}",
                    "port_handling": "served by Stratus"}
    return None


FINDERS = (("node", _node_plan), ("java", _java_plan), ("python", _python_plan), ("static", _static_plan))


def detect_project(folder: Path) -> dict:
    """How to run `folder`, with a report to show before it is sent."""
    folder = Path(folder)
    if not folder.is_dir(): raise ValueError("project folder does not exist")
    name = re.sub(r"[^A-Za-z0-9 _.-]+", "-", folder.name).strip(" -.") or "project"
    root = project_root(folder)
    found_languages = languages(root)
    database = find_database(root)
    problems: list[str] = []
    notes: list[str] = []
    reasons: list[str] = []
    confidence = "high"
    hint = readme_hint(root)

    manifest = read_manifest(root)
    if not (manifest and manifest.get("runtime") and manifest.get("start")):
        reason = unsupported_reason(root)
        if reason: raise ValueError(reason)
    if manifest and manifest.get("runtime") and manifest.get("start"):
        plan = {"framework": f"{manifest['runtime'].title()} (from stratus.yaml)", "kind": f"{manifest['runtime'].title()} project",
                "runtime": manifest["runtime"], "entry": "stratus.yaml", "start": manifest["start"],
                "build": manifest.get("build", ""), "port_handling": "$PORT in the start command"}
        reasons.append("stratus.yaml says how to run it")
        name = manifest.get("name") or name
        database = manifest.get("database", database)
    else:
        plan = None
        for runtime, finder in FINDERS:
            found = finder(root, hint)
            if found:
                plan = {"runtime": runtime, "build": "", **found}
                break
        if plan is None:
            others = [language for language in found_languages if language in UNSUPPORTED]
            if others:
                raise ValueError(f"{FAMILY.get(others[0], others[0])} projects aren't supported. {SUPPORTED_TEXT}")
            raise ValueError("could not tell how to run this folder: add index.html, app.py, package.json "
                             "or a Java file with main, or a stratus.yaml")
        if plan.get("problem"): problems.append(plan.pop("problem"))
        if plan.get("note"): notes.append(plan.pop("note")); confidence = "medium"
        if plan.get("reason"): reasons.append(plan.pop("reason"))
        if "the only" in " ".join(reasons) or "README" in " ".join(reasons): confidence = "medium"

    # A missing Node.js or JDK is not a reason to refuse: the host downloads a
    # portable one the first time a project needs it (core/system/runtimes.py).
    from core.system import runtimes
    if plan["runtime"] in runtimes.COMMANDS and not runtimes.present(plan["runtime"]):
        notes.append(f"the host downloads a portable {'JDK' if plan['runtime'] == 'java' else 'Node.js'} "
                     "the first time it needs one")
    needs = dependencies(root, plan["runtime"])
    if plan["runtime"] == "python":
        for package in plan.get("needs") or []:
            if package not in [name.lower() for name in needs["packages"]]:
                needs["packages"].append(package); needs["source"] = needs["source"] or "the start command"
        windows = sorted({DESKTOP_ONLY[name] for name in python_imports(root) + _stdlib_imports(root) if name in DESKTOP_ONLY})
        if windows:
            problems.append(f"it opens a desktop window ({', '.join(windows)}); a server has no screen, so it can't run here")
    if plan["runtime"] == "java":
        _, missing = java_libraries(root)
        if missing:
            problems.append(f"it uses the Java library {missing[0]}, which is not included; put its .jar in a lib/ folder")

    summary = f"Detected: {plan['kind']}, will run {plan['start']}"
    if plan.get("build") and not plan["build"].lower().startswith("echo"):
        summary += f" after building with {plan['build'].split(' ')[0]}"
    if needs["packages"] and needs["tool"] != "jdk": summary += f", installs {len(needs['packages'])} package(s)"
    if database: summary += f", database from {database}"
    subfolder = "" if root == folder else root.relative_to(folder).as_posix()
    return {"name": name[:64], "runtime": plan["runtime"], "kind": plan["kind"], "framework": plan.get("framework", plan["kind"]),
            "entry": plan.get("entry", ""), "start": plan["start"], "build": plan.get("build", ""),
            "database": database, "database_setup": (f"SQLite database built once from {database}" if database else "none"),
            "languages": found_languages, "port_handling": plan.get("port_handling", ""), "confidence": confidence,
            "reasons": reasons, "subfolder": subfolder, "summary": summary, "problems": problems, "notes": notes,
            "dependencies": needs,
            "estimate": estimate_resources(root, {"runtime": plan["runtime"], "framework": plan.get("framework", ""),
                                                  "database": database, "start": plan["start"]})}


def find_candidates(folder: Path) -> list[dict]:
    """The apps in a folder: one for an ordinary project, several when it holds several.

    Each entry is {"path": Path, "plan": plan}. When the folder itself is a
    clear project only that is returned; otherwise each subfolder that is one.
    """
    folder = Path(folder)
    try: plan = detect_project(folder)
    except ValueError: plan = None
    # The folder itself is the app: nothing to choose.
    if plan and not plan.get("subfolder") and plan["confidence"] == "high" and "/" not in plan.get("entry", ""):
        return [{"path": folder, "plan": plan}]
    found = []
    for item in sorted(folder.iterdir()):
        if not item.is_dir() or item.name in SKIP_DIRS or item.name.startswith("."): continue
        try: found.append({"path": item, "plan": detect_project(item)})
        except ValueError: continue
    if len(found) >= 2: return found
    return [{"path": folder, "plan": plan}] if plan else found


# Rough RAM a runtime needs before the project adds anything (MB).
BASE_RAM = {"static": 25, "python": 35, "node": 55, "java": 110}
FRAMEWORK_RAM = {"Flask": 30, "FastAPI": 60, "Django": 90, "Express": 25, "React/Vite": 0}
BASE_CPU = {"static": 5, "python": 10, "node": 10, "java": 25}


def estimate_resources(folder: Path, plan: dict) -> dict:
    """About how much RAM, CPU and disk a project needs, with a 1.5x margin recommended.

    Built from the runtime's own cost (a JVM is heavier than a static site),
    the framework, how many dependencies it lists, how big it is, and its
    database. It is an estimate to plan with, not a measurement.
    """
    folder = Path(folder)
    size = sum(path.stat().st_size for path in folder.rglob("*")
               if path.is_file() and not SKIP_DIRS.intersection(path.relative_to(folder).parts))
    size_mb = size / 1048576
    runtime = plan.get("runtime", "static")
    ram = BASE_RAM.get(runtime, 50) + FRAMEWORK_RAM.get(plan.get("framework", ""), 0)
    dependencies = 0
    requirements = _read(folder / "requirements.txt")
    dependencies += len([line for line in requirements.splitlines() if line.strip() and not line.startswith("#")])
    try:
        package = json.loads(_read(folder / "package.json") or "{}")
        dependencies += len(package.get("dependencies") or {})
    except ValueError:
        pass
    ram += dependencies * 8
    if str(plan.get("start", "")).startswith("npm"): ram += 50              # npm itself stays running beside node
    if runtime in {"python", "node", "java"}: ram += min(size_mb, 50) * 0.5     # code loaded into memory
    if plan.get("database"): ram += 10
    ram = int(round(ram))
    recommended = int(-(-ram * 1.5 // 32) * 32)                                    # 1.5x, rounded up to 32 MB
    disk = int(size_mb + (5 if plan.get("database") else 0) + (100 if requirements or dependencies else 0)) + 1
    return {"ram_mb": ram, "recommended_mb": recommended, "cpu_percent": BASE_CPU.get(runtime, 10),
            "disk_mb": disk, "text": f"Needs about {ram} MB RAM; recommended {recommended} MB"}


def fit_check(estimate: dict, limit_mb: int, free_mb: int) -> dict:
    """Does a project fit the host's per-app RAM limit and this laptop's free RAM?

    Returns {"verdict": "fits" | "over_limit" | "too_big", "text", "allow_mb"}.
    """
    needed = int(estimate.get("recommended_mb") or estimate.get("ram_mb") or 0)
    if free_mb and needed > free_mb:
        return {"verdict": "too_big", "allow_mb": 0,
                "text": f"Too big for this laptop: needs ~{needed} MB, only {free_mb} MB free for projects"}
    if limit_mb and needed > limit_mb:
        return {"verdict": "over_limit", "allow_mb": needed,
                "text": f"Needs more than your limit: give it about {needed} MB"}
    return {"verdict": "fits", "allow_mb": 0, "text": f"Fits within your limit ({limit_mb} MB)"}


def write_manifest(folder: Path, plan: dict) -> None:
    """Record a detected plan as stratus.yaml, which the rest of the host reads."""
    lines = [f"name: {plan['name']}", f"runtime: {plan['runtime']}", f"start: {plan['start']}"]
    if plan.get("build"): lines.append(f"build: {plan['build']}")
    if plan.get("database"): lines.append(f"database: {plan['database']}")
    lines.append("auto_start: false")
    (folder / "stratus.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


def report_lines(plan: dict) -> list[str]:
    """The detection report, as lines a person can read before sending."""
    langs = ", ".join(f"{name} ({count})" for name, count in plan.get("languages", {}).items()) or "—"
    lines = [f"Languages: {langs}",
             f"Framework: {plan.get('framework', '')}",
             f"Entry point: {plan.get('entry') or '—'}"]
    if plan.get("subfolder"): lines.append(f"Project folder: {plan['subfolder']}/")
    lines += [f"Build: {plan.get('build') or 'nothing to build'}",
              f"Start: {plan.get('start')}",
              f"Port: {plan.get('port_handling') or '—'}",
              f"Database: {plan.get('database_setup', 'none')}",
              f"Confidence: {plan.get('confidence', '')}" + (f" ({'; '.join(plan['reasons'])})" if plan.get("reasons") else "")]
    if plan.get("dependencies"): lines.append(f"Dependencies: {dependency_line(plan['dependencies'])}")
    if plan.get("estimate"): lines.append(f"Resources: {plan['estimate']['text']} · about {plan['estimate']['disk_mb']} MB disk")
    return lines
