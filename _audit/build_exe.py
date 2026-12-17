# -*- coding: utf-8 -*-
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.join(ROOT, "build")
CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
out = (os.path.abspath(sys.argv[1]) if len(sys.argv) > 1
       else os.path.join(ROOT, "dist", "BunnySwitch.exe"))

env = dict(os.environ)
env["PATH"] = r"C:\Windows\System32;C:\Windows"
p = subprocess.run([CSC, "/nologo", "/target:winexe", "/platform:anycpu",
                    "/optimize+", "/out:" + out, "/win32manifest:app.manifest",
                    "/r:System.Web.Extensions.dll", "BunnySwitch.cs",
                    "AssemblyInfo.cs"],
                   cwd=BUILD, env=env, capture_output=True, text=True,
                   encoding="utf-8", errors="replace")
print(p.stdout)
print(p.stderr)
print("exit", p.returncode)
