@echo off
rem Installs the TameMyCerts ACME Server, or upgrades an existing installation.
rem
rem 1. Keep this file in one folder with the release's TameMyCerts.Acme.Server MSI.
rem 2. Fill in the required values below, and any optional one you need. CONNECTIONSTRING and
rem    DEDICATEDHOST come set for a host dedicated to the ACME Server, with its SQL Server on it.
rem 3. Run this file as an administrator, or unattended as LocalSystem, the account software
rem    distribution and a scheduled task run it as. Run as LocalSystem, it shows nothing, waits for
rem    nobody, and leaves any restart, which msiexec reports as exit code 3010, to what started it.
rem
rem An upgrade needs none of the values. When the ACME Server is already installed on this host,
rem this file says so and upgrades it with the values it was installed with, and the values below
rem are not used. To change one on an upgrade, use the msiexec command the User Guide shows.
rem
rem The account you run it with creates the database, so it needs that right on the SQL Server.
rem LocalSystem reaches a SQL Server on this host as NT AUTHORITY\SYSTEM; do not run it as
rem LocalSystem against a SQL Server on another host, which it reaches as this computer's account.
rem The package itself checks every value, and says what is wrong with it.
rem
rem Every property is explained in the User Guide, chapter "Installing, upgrading and uninstalling":
rem https://docs.tamemycerts.com
rem
rem An Enrollment Identity that is a domain user needs a password, which does not belong in a file:
rem install that one with the msiexec command the same chapter shows.

setlocal

rem ------------------------------------- Required --------------------------------------------

rem The DNS name ACME clients reach this ACME Server at, for example acme.contoso.com
set "SITEHOSTNAME="

rem The SQL Server and the database to use, with integrated security. As given, SQL Server
rem Express on this host, in the instance SQLEXPRESS its setup creates. For the default instance,
rem put (local) in place of .\SQLEXPRESS; for a SQL Server on another host, put its name there, and
rem consider Encrypt=true once that SQL Server has a certificate for its name which this host trusts.
set "CONNECTIONSTRING=Server=.\SQLEXPRESS;Database=TameMyCertsAcme;Integrated Security=true;Encrypt=false"

rem As given, this confirms that this host is dedicated to the ACME Server, which then enrolls as
rem the Application Pool Identity. If the host is not dedicated, set this to 0 and set
rem ENROLLMENTACCOUNT below to a group managed service account instead.
set "DEDICATEDHOST=1"

rem ------------------------------------- Optional --------------------------------------------
rem To use one, remove the "rem " in front of its set line and change the value.

rem The canonical base URL, if it is not https:// followed by SITEHOSTNAME.
rem set "BASEURL=https://acme.contoso.com:8443"

rem The Enrollment Identity, instead of the Application Pool Identity: a group managed service
rem account, written DOMAIN\name$.
rem set "ENROLLMENTACCOUNT=CONTOSO\acme-svc$"

rem The IIS site's name.
rem set "SITENAME=TameMyCerts ACME Server"

rem The application pool's name.
rem set "APPPOOLNAME=TameMyCerts ACME Server"

rem The port of the HTTP binding the installer creates.
rem set "SITEPORT=80"

rem Where the Diagnostic Log goes.
rem set "LOGDIRECTORY=D:\Logs\TameMyCerts\ACME-Server"

rem The name granted data access on the database, if it is not the one the installer works out.
rem set "DATAACCESSACCOUNT=CONTOSO\ACME01$"

rem The name granted in place of the machine account when SQL Server runs on this host.
rem set "DATAACCESSVIRTUALACCOUNT=IIS APPPOOL\TameMyCerts ACME Server"

rem The name granted write access to the Diagnostic Log's directory.
rem set "LOGDIRECTORYACCOUNT=IIS APPPOOL\TameMyCerts ACME Server"

rem ---------------------------- Nothing below this line needs changing -----------------------

rem Full paths, because this runs elevated from a folder of downloads, and cmd.exe looks for a
rem bare program name in the current folder first. A property left empty counts as not given.

rem An elevated administrator's token carries the High Mandatory Level, S-1-16-12288, and a token
rem of LocalSystem, which software distribution and a scheduled task run as, the System Mandatory
rem Level, S-1-16-16384. This asks the token itself, so it does not depend on any service running.
rem Run as LocalSystem, nobody sees a message box or answers pause, so msiexec runs without a user
rem interface, which still writes the log, and leaves a restart to whatever started this file.
set "quiet="
"%SystemRoot%\System32\whoami.exe" /groups | "%SystemRoot%\System32\findstr.exe" /C:"S-1-16-12288" >nul
if not errorlevel 1 goto elevated
"%SystemRoot%\System32\whoami.exe" /groups | "%SystemRoot%\System32\findstr.exe" /C:"S-1-16-16384" >nul
if errorlevel 1 goto notElevated
set "quiet=/qn /norestart"

:elevated

rem A release names its package with its version, TameMyCerts.Acme.Server-1.2.3.msi, and other
rem builds hand it out as TameMyCerts.Acme.Server.msi, so both names are taken.
set "count=0"
for %%P in ("%~dp0TameMyCerts.Acme.Server*.msi") do (
    set "package=%%~fP"
    set /a count+=1
)
if %count% equ 0 goto noPackage
if %count% gtr 1 goto severalPackages

set "log=%~dp0install.log"

rem The package writes this key and an uninstall removes it, so it marks an existing installation,
rem and an upgrade takes every value from it and from the settings file. The package is 64-bit,
rem so /reg:64 reads its key even when this runs in a 32-bit cmd.exe.
"%SystemRoot%\System32\reg.exe" query "HKLM\SOFTWARE\TameMyCerts\ACME Server" /reg:64 >nul 2>&1
if not errorlevel 1 goto upgrade

"%SystemRoot%\System32\msiexec.exe" /i "%package%" ^
    SITEHOSTNAME="%SITEHOSTNAME%" ^
    CONNECTIONSTRING="%CONNECTIONSTRING%" ^
    DEDICATEDHOST="%DEDICATEDHOST%" ^
    BASEURL="%BASEURL%" ^
    ENROLLMENTACCOUNT="%ENROLLMENTACCOUNT%" ^
    SITENAME="%SITENAME%" ^
    APPPOOLNAME="%APPPOOLNAME%" ^
    SITEPORT="%SITEPORT%" ^
    LOGDIRECTORY="%LOGDIRECTORY%" ^
    DATAACCESSACCOUNT="%DATAACCESSACCOUNT%" ^
    DATAACCESSVIRTUALACCOUNT="%DATAACCESSVIRTUALACCOUNT%" ^
    LOGDIRECTORYACCOUNT="%LOGDIRECTORYACCOUNT%" ^
    /l*v "%log%" %quiet%
set "result=%errorlevel%"
goto report

:upgrade
echo An existing installation was found; it is upgraded with the values it was installed with, and the values in this file are not used.
"%SystemRoot%\System32\msiexec.exe" /i "%package%" /l*v "%log%" %quiet%
set "result=%errorlevel%"

:report
echo.
echo msiexec ended with exit code %result%. 0 means success; for anything else, read the log.
echo The log is "%log%"
goto end

:notElevated
echo This file has to run as an administrator: right-click it and choose Run as administrator. Software distribution runs it as LocalSystem.
set "result=1"
goto end

:noPackage
echo No TameMyCerts.Acme.Server*.msi was found beside this file. Put the release's package here.
set "result=1"
goto end

:severalPackages
echo %count% TameMyCerts.Acme.Server*.msi files were found beside this file. Leave only the one to install.
set "result=1"
goto end

:end
echo.
if not defined quiet pause
endlocal & exit /b %result%
