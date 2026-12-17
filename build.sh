#!/bin/sh
# Cross-compile for Windows using .NET Framework 4.8 reference assemblies.
set -eu

cd "$(dirname "$0")"
mkdir -p bin
REFS=.cache/build/.NETFramework/v4.8
if [ ! -f .cache/net48.ready ]; then
  mkdir -p .cache
  curl -fsSLo .cache/net48.nupkg https://api.nuget.org/v3-flatcontainer/microsoft.netframework.referenceassemblies.net48/1.0.3/microsoft.netframework.referenceassemblies.net48.1.0.3.nupkg
  echo "8a7e348538e7eb91351696911689f49e3d4f63f8bab517432bbe159b8b1104a2  .cache/net48.nupkg" | sha256sum -c -
  python3 -I -c 'import zipfile,sys;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' .cache/net48.nupkg .cache
  touch .cache/net48.ready
fi
R=/src/$REFS
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src:ro" -v "$PWD/bin:/src/bin" -w /src mono:6.12 csc -noconfig -nostdlib -langversion:5 @build.rsp \
  -r:$R/mscorlib.dll -r:$R/System.dll -r:$R/System.Core.dll -r:$R/System.Security.dll -r:$R/System.Xml.dll \
  -r:$R/Microsoft.CSharp.dll -r:$R/System.Windows.Forms.dll -r:$R/System.Drawing.dll \
  src/*.cs
