SERVICE_DB = {
    1:'tcpmux',7:'echo',9:'discard',11:'systat',13:'daytime',17:'qotd',
    19:'chargen',20:'ftp-data',21:'ftp',22:'ssh',23:'telnet',25:'smtp',
    37:'time',42:'nameserver',43:'whois',49:'tacacs',53:'domain',
    67:'dhcps',68:'dhcpc',69:'tftp',70:'gopher',79:'finger',80:'http',
    88:'kerberos-sec',102:'iso-tsap',110:'pop3',111:'rpcbind',113:'ident',
    119:'nntp',123:'ntp',135:'msrpc',137:'netbios-ns',138:'netbios-dgm',
    139:'netbios-ssn',143:'imap',161:'snmp',162:'snmptrap',179:'bgp',
    194:'irc',389:'ldap',443:'https',444:'snpp',445:'microsoft-ds',
    465:'smtps',500:'isakmp',502:'modbus',512:'exec',513:'login',
    514:'shell',515:'printer',523:'ibm-db2',543:'klogin',544:'kshell',
    548:'afp',554:'rtsp',587:'submission',593:'http-rpc-epmap',
    631:'ipp',636:'ldapssl',646:'ldp',873:'rsync',902:'vmware-auth',
    990:'ftps',992:'telnets',993:'imaps',995:'pop3s',
    1025:'NFS-or-IIS',1026:'LSA-or-nterm',1027:'IIS',1028:'unknown',
    1029:'ms-lsa',1080:'socks',1099:'rmiregistry',1194:'openvpn',
    1214:'fasttrack',1241:'nessus',1311:'rxmon',1352:'lotusnotes',
    1433:'ms-sql-s',1434:'ms-sql-m',1494:'citrix-ica',1521:'oracle',
    1524:'ingreslock',1527:'tlisrv',1533:'virtual-places',
    1720:'h323q931',1723:'pptp',1755:'wms',1812:'radius',1813:'radacct',
    1863:'msnp',1900:'upnp',2000:'cisco-sccp',2049:'nfs',
    2082:'cpanel',2083:'cpanels',2086:'whm',2087:'whms',
    2100:'amiganetfs',2121:'ccproxy-ftp',2222:'EtherNetIP',
    2375:'docker',2376:'docker-ssl',2379:'etcd',2380:'etcd-peer',
    2483:'oracle-tls',2484:'oracle-tls',2638:'sybase',
    3000:'http-dev',3001:'nessus',3128:'squid-http',3268:'globalcatLDAP',
    3269:'globalcatLDAPssl',3306:'mysql',3389:'ms-wbt-server',
    3690:'svn',4000:'remoteanything',4369:'epmd',4444:'krb524',
    4567:'tram',4848:'glassfish',4899:'radmin',
    5000:'upnp',5001:'commplex-main',5060:'sip',5061:'sip-tls',
    5355:'llmnr',5357:'wsdapi',5432:'postgresql',5500:'hotline',
    5601:'kibana',5672:'amqp',5800:'vnc-http',5900:'vnc',
    5901:'vnc-1',5985:'wsman',5986:'wsmans',
    6000:'x11',6001:'x11:1',6379:'redis',6443:'sun-sr-https',
    6666:'irc',6667:'irc',6668:'irc',6669:'irc',
    7001:'afs3-callback',7071:'nexus',7077:'spark',
    8000:'http-alt',8001:'http-alt',8008:'http',8009:'ajp13',
    8080:'http-proxy',8081:'blackice-icecap',8443:'https-alt',
    8888:'sun-answerbook',8983:'solr',9000:'cslistener',
    9001:'etlservicemgr',9090:'zeus-admin',9091:'xmltec-xmlmail',
    9100:'pdl-datastream',9200:'wap-wsp',9300:'vrace',
    9418:'git',9999:'abyss',10000:'snet-sensor-mgmt',
    11211:'memcache',15672:'rabbitmq-mgmt',27017:'mongod',
    27018:'mongod-shard',27019:'mongod-config',28017:'mongod-http',
    49152:'msrpc',49153:'msrpc',49154:'msrpc',49155:'msrpc',
    49156:'msrpc',49157:'msrpc',49158:'msrpc',49159:'msrpc',
    50000:'ibm-db2',55555:'unknown',61616:'activemq',
}

# ── Banner grabbing patterns ──────────────────────────────────────────────────
BANNER_PROBES = {
    'http':  b'HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n',
    'https': b'',  # TLS — just check connection
    'ftp':   b'',  # passive — server sends banner first
    'smtp':  b'',
    'ssh':   b'',
    'pop3':  b'',
    'imap':  b'',
    'generic': b'',
}

# ── Risk database ─────────────────────────────────────────────────────────────
RISK_DB = {
    21:'HIGH',23:'HIGH',512:'HIGH',513:'HIGH',514:'HIGH',
    135:'HIGH',137:'HIGH',138:'HIGH',139:'HIGH',445:'HIGH',
    3389:'HIGH',5900:'HIGH',4899:'HIGH',5800:'HIGH',
    1080:'HIGH',6000:'HIGH',2375:'HIGH',
    25:'MEDIUM',110:'MEDIUM',143:'MEDIUM',161:'MEDIUM',162:'MEDIUM',
    1433:'MEDIUM',3306:'MEDIUM',5432:'MEDIUM',6379:'MEDIUM',
    27017:'MEDIUM',2049:'MEDIUM',111:'MEDIUM',1521:'MEDIUM',
    1723:'MEDIUM',5060:'MEDIUM',9200:'MEDIUM',11211:'MEDIUM',
    80:'LOW',443:'LOW',22:'LOW',53:'LOW',8080:'LOW',8443:'LOW',
    8000:'LOW',587:'LOW',993:'LOW',995:'LOW',465:'LOW',
    631:'LOW',873:'LOW',8888:'LOW',3128:'LOW',
}


def parse_banner(banner, port):
    """Extract service version from raw banner."""
    if not banner:
        return None
    banner = banner.strip()

    # SSH: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4
    if banner.startswith('SSH-'):
        return banner.split('\n')[0][:80]

    # FTP: 220 vsftpd 3.0.5 / 220 ProFTPD 1.3.6
    if banner.startswith('220'):
        return banner.split('\n')[0][:80]

    # SMTP: 220 mail.example.com ESMTP Postfix
    if banner.startswith('220') and port == 25:
        return banner.split('\n')[0][:80]

    # HTTP server header
    if 'HTTP/' in banner or 'Server:' in banner:
        for line in banner.split('\n'):
            if line.lower().startswith('server:'):
                return line.strip()[:80]
        if banner.startswith('HTTP'):
            return banner.split('\n')[0][:60]

    # MySQL: version in first bytes
    if port == 3306 and len(banner) > 4:
        try:
            null = banner.index('\x00', 4)
            ver = banner[4:null]
            if ver and ver[0].isdigit():
                return f'MySQL {ver}'
        except:
            pass

    # Redis: +PONG or -ERR
    if port == 6379:
        if banner.startswith('+') or banner.startswith('-') or banner.startswith('*'):
            return f'Redis ({banner[:30]})'

    # Generic: return first 80 chars if printable
    printable = ''.join(c for c in banner if c.isprintable())
    if len(printable) > 5:
        return printable[:80]
    return None



def presets():
    COMMON = [21,22,23,25,53,80,110,111,135,139,143,443,445,
              465,587,631,993,995,1433,1521,1723,2049,3306,
              3389,5432,5900,5985,6379,8080,8443,27017,
              49152,49153,49154,49155]

    TOP100 = sorted(set(COMMON + [
        7,9,13,17,19,37,42,43,49,67,69,70,79,81,88,102,113,
        119,123,161,162,179,194,389,444,500,512,513,514,515,
        523,543,544,548,554,593,636,646,873,902,990,992,1025,
        1026,1027,1028,1029,1080,1099,1194,1241,1352,1434,
        1494,1524,1720,1755,1812,1813,1863,1900,2000,2121,
        2222,3000,3128,3268,3269,3690,4444,4899,5000,5060,
        5357,5800,5901,6000,6001,6667,7001,8000,8001,8008,
        8009,8081,8888,9000,9090,9100,9200,9418,9999,10000,
        49156,49157,49158,49159,50000,
    ]))

    return {"common": COMMON, "top100": TOP100}
