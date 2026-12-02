# 节点身份与集群授权

一把节点私钥可用于多个集群。普通根 CA 签发集群 CA，也可将身份签发委托给普通中间 CA。节点证书证明私钥持有者的身份；每个集群独立签发一份绑定同一公钥的授权。每个运行中的节点固定一个根和一张集群 CA，管理自己的拓扑、主地址和会话。[握手时序](mesh.md#tls-与成员身份)

| 凭据 | 签发者 | 内容和使用时机 |
| --- | --- | --- |
| 节点证书 | 普通根或普通身份中间 CA | TLS 握手出示的公钥身份证书，供各集群识别节点。 |
| 集群 CA | 普通根 | 网络名、两个成员网段、可委派的路由和 VIP 范围。 |
| 站点 CA（可选） | 集群 CA 或其下级 | 收窄成员地址和业务权限的签发范围。 |
| 集群授权 | 集群 CA 或站点 CA | 包含该节点公钥、集群双栈地址和网络权限，TLS 建立后出示。 |

`PeerID` 是公钥 SubjectPublicKeyInfo 的 DER 编码的 SHA-256 摘要，显示为 64 个小写十六进制字符。运行 `waysplice pki inspect -fingerprint -in node.pem` 可查看此值。同钥续签节点证书时，各集群原有的有效授权仍然可用。换钥会产生新的身份，需要为新公钥签发授权，并更新引用旧 ID 的宿主配置。

## 签发证书

以下命令在仓库根目录运行，生成双进程示例所用的凭据文件。示例在同一台机器上生成密钥。跨机器签发时，申请方保留私钥并提交 CSR，签发者通过可信渠道取得用于 `-approved-key` 的公钥指纹。

```sh
lab=$(mktemp -d)
go build -o "$lab/waysplice" ./cmd/waysplice
(
  set -eu
  cd "$lab"
  ./waysplice pki keygen -out root.key
  ./waysplice pki root -key root.key -name "Identity Root" -path-len 2 -out root.pem
  ./waysplice pki keygen -out ca.key
  ./waysplice pki request -key ca.key -out ca.csr
  ./waysplice pki issue -role ca -cluster -network demo -name "Demo Cluster" -path-len 1 \
    -permit-ips 10.13.0.0/24,fd13::/64 -ca root.pem -ca-key root.key -in ca.csr \
    -approved-key "$(./waysplice pki inspect -in ca.key -fingerprint)" -out ca.pem
  n=0
  for name in alice bob; do
    n=$((n + 1))
    ./waysplice pki keygen -out "$name.key"
    ./waysplice pki request -key "$name.key" -out "$name.csr"
    id=$(./waysplice pki inspect -in "$name.key" -fingerprint)
    ./waysplice pki issue -role node -ca root.pem -ca-key root.key -in "$name.csr" \
      -approved-key "$id" -days 7 -out "$name.pem"
    ./waysplice pki issue -role grant -ca ca.pem -ca-key ca.key -in "$name.csr" \
      -approved-key "$id" -ipv4 "10.13.0.$n" -ipv6 "fd13::$n" -days 7 -out "$name.leaf"
    cat "$name.leaf" ca.pem > "$name.grant"
    ./waysplice pki verify -root root.pem -peer "$id" -in "$name.pem"
    ./waysplice pki verify -role grant -root root.pem -cluster-ca ca.pem -peer "$id" -in "$name.grant"
  done
)
```

`keygen` 默认生成 Ed25519 私钥，`-algorithm` 也可指定 `p256`、`rsa`（3072 位）或 `ml-dsa-44`。`keygen` 写出明文 PKCS#8 PEM，`request` 写出 PKCS#10 CSR。使用 Admin 保存带口令的 CA 私钥时，见[签发工作台](admin.md#ca-私钥口令)。

`root` 和 `issue -role ca` 可用 `-signature-algorithm` 指定 CA 证书的签名算法，省略时由 Go 按签发密钥选择。例如 RSA 签发者可选 `SHA256-RSAPSS`。`waysplice pki inspect -in ca.pem` 输出证书本身的公钥类型 `publicKey` 和签发时的签名算法 `signature`。

签发任意子证书时，可重复传入 `-crl-url http://10.13.0.10:8080/root.crl -crl-url https://pki.example.org/root.crl` 通过 Go 的 `x509.Certificate.CRLDistributionPoints` 写入非关键的 `cRLDistributionPoints` 扩展（OID `2.5.29.31`）。分发点的 `fullName` 中填写可直接取得直属签发者完整 CRL 的 HTTP 或 HTTPS URI。签发下一级证书应换用这一级签发者自己的 URI。HTTP 地址必须使用数字 IP，运行时只走所属集群的认证路径。强制部署的每张非根证书须包含一个外部 HTTPS 恢复地址，签第一张下级 CA 前即确定根名单入口。更改地址需要重签相应证书。[RFC 5280 §4.2.1.13](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13)

使用身份中间 CA 时，以普通上级签发 `issue -role ca` 并省略网络范围；签节点时 `-ca` 提供从身份签发者到普通根的完整 PEM 链。交付的 `node.pem` 按节点叶、直属中间 CA、其余中间 CA 排列。验证端单独安装根证书。[Go 示例](../examples/pki/main.go)

中间 CA 在标准 `extendedKeyUsage` 扩展（OID `2.5.29.37`）中声明用途。身份 CA 必须恰好包含 `clientAuth`、`serverAuth`，集群和站点 CA 必须恰好包含 `codeSigning`。普通根省略 EKU，可签发两类分支。签发 API 按委派链自动设置用途，导入、TLS 和 CMS 验证均检查整条链上的用途。[RFC 5280 §4.2.1.12](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12)

`-path-len` 通过标准 `basicConstraints` 扩展设置允许的下级 CA 深度，默认 0，只允许叶证书。叶的具体类型由用途和项目证书格式共同校验。需要再委派一级时填 1。各级都受祖先深度约束。`pki inspect` 输出签入的 `extendedKeyUsage` 和 `pathLen`。[RFC 5280 §4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9)

## 签发范围

| 证书 | 签发配置 | `waysplice pki inspect` |
| --- | --- | --- |
| 集群 CA | `issue -role ca -cluster -network demo -permit-ips IPv4网段,IPv6网段` 固定两个成员网段。省略 `-routes` 时签入 `0.0.0.0/0` 和 `::/0`，可显式缩小；`-anycast-pools` 委派服务地址池。 | `memberIPv4`、`memberIPv6` |
| 站点 CA | `issue -role ca -permit-ips IPv4范围,IPv6范围` 指定双栈签发范围，同族可列多段。每段须在上级许可内，并避开上级排除范围。网络名取自签发链。省略 `-routes` 时继承上级的有效路由范围。集群或站点签发时传 `-routes ''` 可将路由委派设为空。任播池默认空。 | `permittedIPs` |
| 集群授权 | `issue -role grant` 继承签发链的网络名，将两个主地址写入 SAN。仅显式填写的 `-routes` 和 `-anycast-ips` 授权给节点，两者默认空。 | `peer`、`routes`、`anycastIPs` |

通过 Go API 或外部 PKI 创建站点 CA 时，若整项 mesh 扩展缺失，该站点继承祖先对路由和任播池的限制。若要把站点限定为只签发普通成员，写入带网络名的 mesh 扩展，并将路由和任播池签为空列表。Go 调用 `IssueCA` 时用 `RoutedPrefixes: []netip.Prefix{}` 显式清空，`nil` 采用签发默认值。两种情况下，主地址都须符合签发链上的 IP 名称约束。

通过站点签发时，`-ca` 文件从直属站点 CA 开始，依次包含其上级直至集群 CA。`-ca-key` 使用直属站点私钥。管理员从上级许可的范围内预留一对主地址。签发和验证授权时都会检查各级 CA 的许可与排除范围。[集群地址分配](addressing.md#签发和分配)

调用方先确认链的末端是自己信任的普通根，再调用 `pki.ValidateIssuerChain(chain, at)` 校验从直属 CA 到该根的委派链。签发端可用 `pki.Issuer.Validate(at)` 同时校验签发密钥和委派链。[签发工作台](admin.md)

## 续签与撤权

启用在线续约时，节点分别为身份和集群授权提交同钥签名请求。签发端将各自的有效期限制在批准的截止时间和签发链以内，已签版本仍按实际序列号撤销。[在线续约](admin.md#在线续约)

手动同钥续签后将新的完整身份链或授权链安装到原路径，并在 Unix 上向进程发送 SIGHUP。已有会话保留握手时的凭据，节点会按实际使用的证书执行吊销。本地紧急处置可以直接指定单张 PEM 证书，私钥泄漏时使用公钥指纹。[服务吊销操作](serve.md#证书吊销)

## 离线签发 CRL

在上面创建的实验目录中运行以下 OpenSSL 命令，由集群 CA 撤销 Bob 当前的授权叶。每个签发者独立保管自己的数据库、编号和 CA 私钥。

```sh
cd "$lab"
mkdir -p crldb
touch crldb/index
test -f crldb/number || echo 01 > crldb/number
cat > crldb/openssl.cnf <<'CONF'
[ca]
default_ca = issuer
[issuer]
database = crldb/index
crlnumber = crldb/number
certificate = ca.pem
private_key = ca.key
default_md = default
default_crl_days = 7
crl_extensions = extensions
[extensions]
authorityKeyIdentifier = keyid:always
CONF
openssl ca -batch -config crldb/openssl.cnf -revoke bob.leaf
openssl ca -batch -config crldb/openssl.cnf -gencrl -out cluster.crl
openssl crl -in cluster.crl -noout -issuer -crlnumber -nextupdate
```

`-gencrl` 使用数据库中的当前记录产生完整名单并递增编号。后续更新须带上此前登记的全部撤销条目，包含已过期证书的序列号。尚无撤销时也可生成带编号和有效期的空名单。

由 OpenSSL 管理的 CA 首次导入工作台时，将名单与 CA 证书一并提交。更新已登记的外部 CA 时，从“吊销清单 → 离线交接”导入同一签发者的新名单。部署节点通过对应签发者的证书服务获得更新。[离线签发与接管](admin.md#离线签发与接管) · [名单发布流程](admin.md#让验证节点收到新名单)

### 在 Go 中接收和查询 CRL

签名 DER 上限为 `pki.MaxCRLBytes`（16 MiB）。在线分发使用 DER，手工导入支持 PEM。

`pki.ParseFullCRL` 校验完整名单的结构和签名。按签发者持续接收更新时，使用 `pki.ParseCRLUpdate(data, issuer, previous)`。首次将 `previous` 设为 `nil`，之后传入同一签发者上次接受的名单。同一份名单可以重复接收。更新名单的编号须递增，签署时间可以相同或更晚，并须保留此前的全部撤销序列号。调用方在安装和授权时检查有效时间。

同时查询多个签发者时，用 `make(pki.RevocationIndex)` 建立索引，对各签发者当前的完整名单调用 `Add`，再用 `Revoked(证书, 直接签发者)` 查询。替换名单时从当前各 CA 的完整名单重建索引。[Go 示例](../examples/pki/main.go)
