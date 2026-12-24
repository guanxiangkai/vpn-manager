from itertools import combinations
import pytest
from vpn_manager import gateway_agent as g
from vpn_manager.home_egress import home_enabled, HomeEgressRouter

def config():
    return dict(management_ip='10.77.60.1', management_port=443,
                local_address='192.0.2.1',
                home_ingress=dict(local_address='10.77.49.1',remote_address='10.77.49.2'),
                home_internet=dict(enabled=True,proxy_snat='10.77.49.3'),
                networks={k:dict(interface=dev, snat=snat, selectors=[dst],forward_destinations=[dst])
                          for k,dev,snat,dst in [('home','tun-home','10.77.49.1','192.168.50.0/24'),
                                                  ('work','wg640','10.77.29.1','192.168.3.0/24')]})

def account(grants):
    return dict(index=2,pool='10.77.64.32/28',reqid=60003,active=True,networks=list(grants))

@pytest.mark.parametrize('grants',[x for n in (1,2,3) for x in combinations(['home','work','proxy'],n)])
def test_access_matrix(grants):
    c=config()
    a=account(grants)
    assert home_enabled(c,a)==('proxy' in grants)
    b=g.home_account(a)
    assert not home_enabled(c,b)
    assert not HomeEgressRouter(c)._desired({'client':b},set())
    assert b['pool']=='10.77.128.32/28'
    assert b['networks']==(['work'] if 'work' in grants else [])
    f=g.NftFirewall(c)
    rules=f.rules({'client':a},set())
    assert ('snat to 10.77.49.3' in rules)==('proxy' in grants)
    assert ('snat to 10.77.49.1' in rules)==('home' in grants)
    assert ('snat to 10.77.29.1' in rules)==('work' in grants)
    assert not any('10.77.128.32/28' in line and 'tun-home' in line for line in rules.splitlines())
    assert b['reqid'] == a['reqid'] + 1024
    assert '0.0.0.0/0' not in g.split_selectors(c,b,home_ingress=True)
    assert not any(' accept' in line and 'reqid' in line for line in f.rules({'client':a},{'client'}).splitlines())
    if grants==('proxy',):
        assert 'tcp dport 443 accept' not in rules
        assert '192.168.0.0/16' in rules and '10.0.0.0/8' in rules
        assert '192.168.3.0/24' not in rules and '192.168.50.0/24' not in rules

def test_no_implicit_proxy_or_unverified_source():
    c=config()
    assert not home_enabled(c,account(['home']))
    c['home_internet']['enabled']=False
    assert not home_enabled(c,account(['proxy']))
    c['home_internet']['enabled']=True
    c['home_internet']['proxy_snat']='10.77.49.1'
    with pytest.raises(g.ProjectionError):
        g.NftFirewall(c).rules({'user':account(['proxy'])},set())


def test_private_resolver_and_colliding_peer_blocked():
    c=config()
    g.validate_ingress(c)
    c['home_internet']['dns']=['192.168.50.1']
    with pytest.raises(g.ProjectionError):
        g.validate_ingress(c)
    c['home_internet']['dns']=[]
    c['home_internet']['proxy_snat']=c['home_ingress']['remote_address']
    with pytest.raises(g.ProjectionError):
        g.validate_ingress(c)


def test_production_ssh_only_on_home_ike_and_never_by_proxy_permission():
    c = config()
    c['cloud_input'] = {'destination': '172.20.11.2', 'tcp_ports': [22]}
    a = account(['cloud', 'proxy'])
    f = g.NftFirewall(c)
    assert g.cloud_input_grant(c, a) is None
    rules = f.rules({g.SYSTEM_ADMIN_USERNAME: a}, set())
    ssh = [l for l in rules.splitlines() if 'tcp dport 22 counter accept' in l]
    assert len(ssh) == 1
    assert 'reqid 61027' in ssh[0] and 'ipsec in ip saddr 10.77.49.2' in ssh[0]
    assert 'ipsec in ip daddr 10.77.49.1' in ssh[0]
    for restricted in (account(['proxy']), dict(a, allowed_services=[])):
        assert 'tcp dport 22 counter accept' not in f.rules({g.SYSTEM_ADMIN_USERNAME: restricted}, set())


def test_proxy_grant_does_not_expand_work_services():
    c = config()
    a = dict(account(['work','proxy']), allowed_services=[
        dict(destination='192.168.3.4/32', protocol='tcp', ports=[9443])])
    rules = g.NftFirewall(c).rules({'member': a}, set())
    work = [l for l in rules.splitlines() if 'oifname "wg640"' in l and 'accept' in l]
    assert len(work) == 2
    assert all('tcp dport { 9443 }' in l and '192.168.3.4/32' in l for l in work)
