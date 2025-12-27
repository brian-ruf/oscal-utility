 #!/bin/bash

# source cccli.sh convert ../data/source/catalog-template.xml --to JSON --out ../data/converted/catalog.json
source cccli.sh convert ../data/source/catalog-template.json --to JSON --output-location ../data/converted/
if [ $? -ne 0 ]; then
    echo "Conversion failed"
    exit 1
fi
source cccli.sh validate ../data/converted/catalog-template.json 
