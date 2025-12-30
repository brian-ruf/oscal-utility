 #!/bin/bash

# source cccli.sh convert ../data/source/catalog-template.xml --to JSON --out ../data/converted/catalog.json
source cccli.sh convert ../data/source/*.xml --to JSON --output-location ../data/converted/ --overwrite
if [ $? -ne 0 ]; then
    echo "Conversion failed"
    exit 1
fi
echo "Conversion succeeded"
# source cccli.sh validate ../data/converted/catalog-template.json 
