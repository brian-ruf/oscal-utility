# CyberCraft CLI (cccli): Build or Run from Native Python

The following will help you build and run CyberCraft CLI from the native Python, which can be useful if you want to test, modify, or inspect the code.

While the intention is to cross-compile to Windows and Mac, this repository is designed to work on Linux. It was created and tested on Ubuntu 24.04.

## Quick Start

These commands will get you started quickly, run these commands from the project root:

1. `cd src`
1. `chmod +x *.sh`
1. `./setup.sh`

With the Python virtual environment active, you can run:
```bash
python cccli.py --version
```

## Dependencies

This relies on the following submodules:
- [brian-ruf/common-python](https://github.com/brian-ruf/common-python/): A collection of Python functions I use often.
- [brian-ruf/oscal-class](https://github.com/brian-ruf/oscal-class/): A Python-based OSCAL class and supporting functions.  

## Setup




1. With your repository's `./src` folder as the default location, issue the following command:
```
git submodule update --recursive
```

2. Import the library into your python modules:


