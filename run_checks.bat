@echo off
REM RepoPilot: runs the tests and the offline benchmarks, writes everything to check_output.txt
cd /d "%~dp0"
set "LOG=%~dp0check_output.txt"
echo === RepoPilot checks %date% %time% === > "%LOG%"
set "ACT="
for %%P in ("%USERPROFILE%\anaconda3" "%USERPROFILE%\miniconda3" "C:\ProgramData\anaconda3" "C:\ProgramData\miniconda3" "%LOCALAPPDATA%\anaconda3" "%LOCALAPPDATA%\miniconda3") do if not defined ACT if exist "%%~P\Scripts\activate.bat" set "ACT=%%~P\Scripts\activate.bat"
if defined ACT (call "%ACT%" servellm) else (call conda activate servellm)
where python >> "%LOG%" 2>&1
python -m pip install -q -r requirements.txt bandit >> "%LOG%" 2>&1
echo === TESTS === >> "%LOG%"
python -m pytest -q >> "%LOG%" 2>&1
echo === BENCHMARK TASKS SELF-CHECK === >> "%LOG%"
python -m repopilot bench --check >> "%LOG%" 2>&1
echo === SCANNER VS BANDIT === >> "%LOG%"
python -m repopilot scan-bench --tools bandit >> "%LOG%" 2>&1
echo === DONE === >> "%LOG%"
echo Done. Results are in check_output.txt
