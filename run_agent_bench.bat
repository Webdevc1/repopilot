@echo off
REM RepoPilot: runs the coding agent on the built-in bug-fix tasks with a local model (Ollama,
REM qwen2.5-coder:7b on your GPU). Results: benchmarks\agent_run\summary.md and results.jsonl,
REM each attempt step by step in benchmarks\agent_run\trajectories, and a log in agent_bench_output.txt.
REM Takes one to two hours and needs no attention; your .env is not changed.
cd /d "%~dp0"
set "LOG=%~dp0agent_bench_output.txt"
echo === RepoPilot agent benchmark %date% %time% === > "%LOG%"
set "ACT="
for %%P in ("%USERPROFILE%\anaconda3" "%USERPROFILE%\miniconda3" "C:\ProgramData\anaconda3" "C:\ProgramData\miniconda3" "%LOCALAPPDATA%\anaconda3" "%LOCALAPPDATA%\miniconda3") do if not defined ACT if exist "%%~P\Scripts\activate.bat" set "ACT=%%~P\Scripts\activate.bat"
if defined ACT (call "%ACT%" servellm) else (call conda activate servellm)

where ollama >nul 2>&1
if errorlevel 1 (
    echo Ollama is not installed. Get it from https://ollama.com/download , then run this again.
    echo Ollama is not installed. >> "%LOG%"
    goto :eof
)
ollama list >nul 2>&1
if errorlevel 1 (
    echo Starting the Ollama server...
    start "Ollama" /min ollama serve
    timeout /t 8 /nobreak >nul
)

echo Downloading qwen2.5-coder:7b (4.7 GB, only the first time)...
ollama pull qwen2.5-coder:7b
if errorlevel 1 (
    echo Could not download the model.
    echo Could not download the model. >> "%LOG%"
    goto :eof
)
REM A copy of the model with a 24k-token context window. Ollama's default is 4k on GPUs under
REM 24 GB, too short for the agent, whose prompts reach about 15k tokens.
> "%TEMP%\repopilot.Modelfile" (echo FROM qwen2.5-coder:7b& echo PARAMETER num_ctx 24576)
ollama create repopilot-coder -f "%TEMP%\repopilot.Modelfile" >> "%LOG%" 2>&1

set "REPOPILOT_BASE_URL=http://localhost:11434/v1"
set "REPOPILOT_API_KEY=ollama"
set "REPOPILOT_MODEL=repopilot-coder"

set "SUITE=python"
where g++ >nul 2>&1 && set "SUITE=all"
if "%SUITE%"=="python" where clang++ >nul 2>&1 && set "SUITE=all"
if "%SUITE%"=="python" where cl >nul 2>&1 && set "SUITE=all"
if "%SUITE%"=="python" (
    echo No C++ compiler found, so only the 8 Python tasks will run.
    echo To add the 8 C++ tasks: winget install --id BrechtSanders.WinLibs.POSIX.UCRT -e   then run this again.
    echo No C++ compiler: Python tasks only. >> "%LOG%"
)

REM Keep the previous run for comparison: benchmarks\agent_run becomes agent_run_1, agent_run_2, ...
set "N=1"
:slot
if exist "benchmarks\agent_run_%N%" (
    set /a N+=1
    goto slot
)
if exist "benchmarks\agent_run" (
    ren "benchmarks\agent_run" "agent_run_%N%"
    echo The previous results were moved to benchmarks\agent_run_%N%
)
echo === MODELS ON THIS COMPUTER === >> "%LOG%"
ollama list >> "%LOG%" 2>&1

echo Running the agent on the %SUITE% suite. This takes a while; progress is in agent_bench_output.txt
REM --no-cache: ask the model every time, so each run is a real measurement rather than a replay of
REM saved replies from an earlier run.
python -m repopilot bench --suite %SUITE% --no-cache >> "%LOG%" 2>&1
nvidia-smi --query-gpu=name,memory.used,memory.total --format=csv >> "%LOG%" 2>&1
ollama ps >> "%LOG%" 2>&1
REM Unload the model now instead of after Ollama's 5-minute wait, to free the GPU and RAM.
ollama stop repopilot-coder >> "%LOG%" 2>&1
echo === DONE %date% %time% === >> "%LOG%"
echo Done. The score is in benchmarks\agent_run\summary.md
pause
