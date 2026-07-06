@echo off
echo.
echo  ============================================
echo   DDoS Attack Detector - Setup (Windows)
echo  ============================================
echo.

:: Verificar Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERRO] Python nao encontrado. Instale em https://www.python.org/
    pause
    exit /b 1
)
echo [OK] Python encontrado

:: Criar venv
if not exist "venv\" (
    echo [INFO] Criando ambiente virtual...
    python -m venv venv
)
echo [OK] Ambiente virtual pronto

:: Ativar e instalar
echo [INFO] Instalando dependencias...
call venv\Scripts\activate.bat
pip install -r requirements.txt --quiet

echo.
echo  ============================================
echo   Setup concluido!
echo  ============================================
echo.
echo  IMPORTANTE: Execute o detector como Administrador.
echo.
echo  Painel web:   python app.py
echo  Terminal:     python cli.py monitor
echo  Simulacao:    python cli.py simulate --type SYN_FLOOD
echo.
echo  Npcap (obrigatorio para captura real):
echo  https://npcap.com/#download
echo.
pause
