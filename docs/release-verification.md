# Release verification checklist

Clean virtual-environment checks were attempted here with both `pip install .` and `pip install -e .`. Both stopped while installing the isolated build requirement `setuptools>=68`: this environment cannot resolve `pypi.org` (`NameResolutionError`, DNS error 11001), and the fresh environment has no local setuptools wheel. The package install and command entry points therefore remain unverified here. Run these exact commands in a clean environment with PyPI access or an approved wheelhouse:

```powershell
py -3.12 -m venv .venv-package
.venv-package\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python -m pip install .
clpd --help
clpd rules list
clpd scan sample_logs\suspicious.log --format auto
deactivate
py -3.12 -m venv .venv-editable
.venv-editable\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e .
Set-Location $env:TEMP
clpd --help
clpd rules list
clpd scan D:\PROJECTS\CLPD\sample_logs\suspicious.log --format auto
```

The package resource test `test_packaged_rule_data_and_rule_linter` verifies built-in rule files are discoverable through `importlib.resources`. The CI workflow also builds a wheel. Docker image builds are exercised in tag workflows but are not published automatically.
