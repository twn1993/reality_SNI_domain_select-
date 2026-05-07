# reality_SNI_domain_select-
dig/nslookup 验证候选域名脚本：A 记录 IP 与扫描结果一致且无 CNAME，方可选为 SNI 目标站

# 用法
1. 首先可以使用 [RealiTLScanner](https://github.com/XTLS/RealiTLScanner) 扫描 VPS 邻近 IP 段，找到合适的目标
```bash
wget https://github.com/XTLS/RealiTLScanner/releases/latest/download/RealiTLScanner-linux-64
chmod +x RealiTLScanner-linux-64
wget https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb
./RealiTLScanner-linux-64 -addr 你的VPS_IP -port 443 -out results.csv
```
2. 使用 find-reality.py 自动跑完筛选
```bash
./find-reality.py results.csv
```
