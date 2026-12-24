@echo off
REM RepoPilot: runs the tests and the offline benchmarks, writes everything to check_output.txt
cd /d "%~dp0"
set "LOG=%~dp0check_output.txt"
echo === RepoPilot checks %date% %time% === > "%LOG%"
set "ACT="
for %%P in ("%USERPROFILE%\anaconda3" "%USERPROFILE%\miniconda3" "C:\ProgramData\anaconda3" "C:\ProgramData\miniconda3" "%LOCALAPPDATA%\anaconda3" "%LOCALAPPDATA%\miniconda3") do if not defined ACT if exist "%%~P\Scripts\activate.bat" set "ACT=%%~P\Scripts\activate.bat"
if defined ACT (call "%ACT%" servellm) else (call conda activate servellm)
echo RepoPilot checks: this takes a few minutes. Keep this window open until it says Done.
echo [1/7] Installing requirements...
where python >> "%LOG%" 2>&1
python -m pip install -q -r requirements.txt bandit flawfinder >> "%LOG%" 2>&1
python -c "import tree_sitter, tree_sitter_c, tree_sitter_cpp, tree_sitter_javascript, tree_sitter_typescript; print('tree-sitter OK')" >> "%LOG%" 2>&1

echo [2/7] Looking for a C++ compiler...
echo === C++ COMPILER === >> "%LOG%"
set "CPP="
where g++ >nul 2>&1 && set "CPP=g++"
if not defined CPP where clang++ >nul 2>&1 && set "CPP=clang++"
if not defined CPP where cl >nul 2>&1 && set "CPP=cl"
if defined CPP (
    echo found: %CPP% >> "%LOG%"
    if not "%CPP%"=="cl" %CPP% --version >> "%LOG%" 2>&1
    set "SUITE=all"
) else (
    echo NONE FOUND: the 8 C++ agent tasks and their tests are skipped. >> "%LOG%"
    echo To add one: winget install --id BrechtSanders.WinLibs.POSIX.UCRT -e   then open a new Anaconda Prompt. >> "%LOG%"
    set "SUITE=python"
)

echo [3/7] Running the tests...
echo === TESTS === >> "%LOG%"
python -m pytest -q -rs >> "%LOG%" 2>&1
echo [4/7] Checking the benchmark tasks...
echo === BENCHMARK TASKS SELF-CHECK (suite: %SUITE%) === >> "%LOG%"
python -m repopilot bench --suite %SUITE% --check >> "%LOG%" 2>&1
echo [5/7] Scanner vs Bandit...
echo === SCANNER VS BANDIT (Python) === >> "%LOG%"
python -m repopilot scan-bench --corpus benchmarks/scan_corpus --tools bandit >> "%LOG%" 2>&1
echo [6/7] Scanner vs Flawfinder...
echo === SCANNER VS FLAWFINDER (C and C++) === >> "%LOG%"
python -m repopilot scan-bench --corpus benchmarks/scan_corpus_c --tools flawfinder >> "%LOG%" 2>&1
echo [7/7] JavaScript and TypeScript scanner...
echo === SCANNER ON JAVASCRIPT AND TYPESCRIPT (njsscan and ESLint rows appear only if installed) === >> "%LOG%"
python -m repopilot scan-bench --corpus benchmarks/scan_corpus_js --tools eslint,njsscan >> "%LOG%" 2>&1
echo === DONE === >> "%LOG%"
echo Done. Results are in check_output.txt
pause
