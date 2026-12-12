"""demo_bank/run.py refuses to start on a non-localhost host."""

import os
import subprocess
import sys


def test_run_refuses_non_localhost():
    env = dict(os.environ)
    env["BANK_HOST"] = "0.0.0.0"
    proc = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, '.'); "
         "from demo_bank.run import main; sys.exit(main())"],
        capture_output=True, text=True, env=env, timeout=10,
        cwd=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    )
    assert proc.returncode == 1
    assert "127.0.0.1" in (proc.stderr + proc.stdout)


def test_seed_module_runs_as_main(tmp_path):
    db_file = tmp_path / "cli_bank.db"
    env = dict(os.environ)
    env["BANK_DB_PATH"] = str(db_file)
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    proc = subprocess.run(
        [sys.executable, "-m", "demo_bank.seed"],
        capture_output=True, text=True, env=env, timeout=10,
        cwd=repo_root,
    )
    assert proc.returncode == 0
    assert "Seeded demo bank" in proc.stdout
    assert db_file.exists() and db_file.stat().st_size > 0