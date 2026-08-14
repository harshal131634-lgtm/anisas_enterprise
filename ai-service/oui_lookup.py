from typing import Dict, Any, Optional

IEEE_OUI_TABLE = {
    # Synology Incorporated
    "00:11:32": "Synology Incorporated",
    "00:22:33": "Synology Incorporated",
    "00:25:11": "Synology Incorporated",
    "00:26:18": "Synology Incorporated",
    "00:28:18": "Synology Incorporated",
    "00:30:48": "Synology Incorporated",
    "00:90:A9": "Synology Incorporated",
    "00:C0:6C": "Synology Incorporated",
    # QNAP Systems
    "00:08:9B": "QNAP Systems",
    "00:0E:8F": "QNAP Systems",
    "00:16:01": "QNAP Systems",
    "00:19:FB": "QNAP Systems",
    "00:20:54": "QNAP Systems",
    "00:24:1D": "QNAP Systems",
    "00:24:3B": "QNAP Systems",
    "00:25:24": "QNAP Systems",
    # Surveillance & Camera Vendors
    "00:40:8C": "Axis Communications",
    "18:68:CB": "Hangzhou Hikvision Digital Technology",
    "28:57:BE": "Hangzhou Hikvision Digital Technology",
    "3C:EF:8C": "Hangzhou Hikvision Digital Technology",
    "40:13:6C": "Zhejiang Dahua Technology",
    "38:AF:29": "Zhejiang Dahua Technology",
    "00:1A:07": "Cisco Systems",
    "00:27:22": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    "00:04:7D": "Pelco Inc",
    "00:07:5D": "Bosch Security Systems",
    "00:0F:7C": "Hanwha Techwin"
}

def lookup_mac_oui(mac_address: Optional[str]) -> Dict[str, Any]:
    """
    Normalizes MAC address format (00-11-32-XX-XX-XX -> 00:11:32)
    and checks against static IEEE OUI database.
    """
    result = {
        "success": False,
        "normalized_mac": None,
        "vendor": None,
        "signal": None,
        "limitations": []
    }

    if not mac_address:
        result["limitations"].append("No MAC address provided for OUI lookup")
        return result

    clean_mac = mac_address.strip().replace("-", ":").upper()
    result["normalized_mac"] = clean_mac
    prefix = clean_mac[:8]

    if prefix in IEEE_OUI_TABLE:
        vendor_name = IEEE_OUI_TABLE[prefix]
        result["success"] = True
        result["vendor"] = vendor_name
        result["signal"] = {
            "signal": "oui_mac_vendor_match",
            "tier": "HIGH",
            "weight": 0.80,
            "raw_reference": f"MAC OUI Prefix '{prefix}' maps to '{vendor_name}'"
        }
    else:
        result["limitations"].append(f"MAC OUI prefix '{prefix}' not matched in local database")

    return result
