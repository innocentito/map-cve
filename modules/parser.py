import xml.etree.ElementTree as ET


def parse_xml(xml_file):
    results = []
    tree = ET.parse(xml_file)
    root = tree.getroot()

    for port in root.iter('port'):
        state_elem = port.find('state')
        if state_elem is None or state_elem.get('state') != "open":
            continue
        service = port.find('service')
        portid = port.get('portid')
        cpe_elem = service.find('cpe') if service is not None else None
        cpe = cpe_elem.text if cpe_elem is not None else None
        results.append({
            "port": portid,
            "state": "open",
            "service": service.get('name') if service is not None else None,
            "product": service.get('product') if service is not None else None,
            "version": service.get('version') if service is not None else None,
            "cpe": cpe,
        })
    return results

if __name__ == "__main__":
    import sys
    for r in parse_xml(sys.argv[1]):
        print(r)