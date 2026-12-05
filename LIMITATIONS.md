# Limitations

## Dataset & Lab Detection Limitations

- **Zero-alert `web_scan` runs (`ATK005`, `ATK010`, `ATK015`):** Three Nikto web reconnaissance scans (`-Tuning 1,2,3` against Apache) genuinely ran on Kali during data generation but produced **zero Wazuh alerts** in `alerts.json`, likely because the narrow tuning flags did not trigger Wazuh's default Apache signatures. As a result, `web_scan` has no alerts in the labeled dataset and is not represented in the evaluation split.
