@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Tek bilgisayarda test

echo.
echo  ==========================================================
echo   Tek bilgisayarda test
echo  ==========================================================
echo.

rem ---------------------------------------------------------------
rem 1) Python'u bul: once "py" (python.org kurulumu), sonra "python"
rem ---------------------------------------------------------------
set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY (
  echo  [HATA] Bu bilgisayarda Python bulunamadi.
  echo.
  echo  Cozum: https://www.python.org/downloads/ adresinden Python 3.10
  echo  veya ustunu indirip kurun. Kurulumun ilk ekraninda
  echo  "Add python.exe to PATH" kutusunu isaretlemeyi unutmayin.
  echo  Kurulumdan sonra bu dosyayi tekrar calistirin.
  echo.
  pause
  exit /b 1
)

rem 2) Surum kontrolu (3.10 ve ustu)
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 (
  echo  [HATA] Python surumu cok eski. Python 3.10 veya ustu gerekiyor.
  %PY% --version
  echo  https://www.python.org/downloads/ adresinden guncel surumu kurun.
  echo.
  pause
  exit /b 1
)

rem 3) Tkinter (arayuz) kontrolu
%PY% -c "import tkinter" >nul 2>&1
if errorlevel 1 (
  echo  [HATA] Python'un arayuz modulu tkinter eksik.
  echo  Python kurulum dosyasini tekrar calistirip "Modify" secin ve
  echo  "tcl/tk and IDLE" kutusunu isaretleyin.
  echo.
  pause
  exit /b 1
)

rem 4) cryptography kutuphanesi: sadece ilk calistirmada internetten kurulur.
%PY% -c "import cryptography" >nul 2>&1
if errorlevel 1 (
  echo  cryptography kutuphanesi kuruluyor, bu islem bir kez yapilir...
  %PY% -m pip install -r requirements.txt
  %PY% -c "import cryptography" >nul 2>&1
  if errorlevel 1 (
    echo.
    echo  [HATA] cryptography kutuphanesi kurulamadi.
    echo  Internet baglantisini kontrol edip su komutu elle calistirin:
    echo      %PY% -m pip install cryptography
    echo.
    pause
    exit /b 1
  )
  echo  Kurulum tamam.
  echo.
)
rem Uc program ayri pencerelerde acilir ve ekrana yan yana dizilir.
echo  Uc program aciliyor: Sertifika Otoritesi, Client 2, Client 1
echo.
echo  Siradaki adimlar:
echo    1. CA penceresinde       "CA'yi baslat"
echo    2. Client 2 penceresinde "Baglanti beklemeye basla"
echo    3. Client 1 penceresinde "Client 2'ye baglan"
echo  CA penceresi her istemci icin onay sorar: "Evet" deyin.
echo  IP kutularini degistirmeyin, tek bilgisayarda 127.0.0.1 kalmali.
echo.
start "CA" %PY% ca.py --test
timeout /t 2 >nul
start "Client 2" %PY% client2.py --test
timeout /t 1 >nul
start "Client 1" %PY% client1.py --test
echo  Programlar acildi. Bu pencere 15 saniye sonra kendiliginden kapanir.
timeout /t 15 >nul
