@echo off
setlocal
rem pushd also works from a UNC path, such as a WSL checkout, by mapping a drive letter.
pushd "%~dp0" || exit /b 1
call :run %*
set "rc=%errorlevel%"
popd
exit /b %rc%

:run
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo Install .NET Framework 4.8 on Windows x64.
    exit /b 1
)
if not exist bin mkdir bin || exit /b 1
set "REFS=/r:System.Security.dll /r:System.Xml.dll /r:Microsoft.CSharp.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll"
if /i "%~1"=="test" goto test
"%CSC%" @build.rsp %REFS% src\*.cs
exit /b %errorlevel%

:test
"%CSC%" /nologo /warnaserror+ /platform:x64 /main:Tests /out:bin\Tests.exe %REFS% src\*.cs tests\Tests.cs
if errorlevel 1 exit /b 1
bin\Tests.exe
exit /b %errorlevel%
