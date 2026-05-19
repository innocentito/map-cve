import xml.etree.ElementTree as ET


def parse_xml(xml_file):
    results = []
    tree = ET.parse(xml_file)
    root = tree.getroot()

    for port in root.iter('port'):
        state = port.find('state').get('state')
        service = port.find('service')
        if state == "open":
            portid = port.get('portid')
            results.append({
                "port": portid,
                "state": state,
                "service": service.get('name') if service is not None else None,
                "product": service.get('product') if service is not None else None,
                "version": service.get('version') if service is not None else None,
            })
    return results

if __name__ == "__main__":
    result = parse_xml("test_scan.xml")
    for r in result:
        print(r)