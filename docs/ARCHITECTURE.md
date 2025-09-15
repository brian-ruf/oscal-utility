# CyberCraft CLI (cccli) Architecture

This is built with Python 3.12 and the following dependencies:




```
[cccli]
README.md
setup.sh
docs/
src/            [Python code]
   ├── requirements.txt
   ├── cccli.py
   ├── output.py
   ├── install_venv.sh
   ├── run.sh
   ├── oscal/  [this submodule]
   |    ├── oscal.py
   |    ├── oscal_class.py
   |    ├── misc.py
   |    └── __init__.py
   ├── common/  [required submodule]
        ├── data.py
        ├── database_sqlite3.py
        ├── database.py
        ├── lfs.py
        ├── helper.py
        ├── network.py
        └── __init__.py
```
