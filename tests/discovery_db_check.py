"""Run against a disposable initialized database only (DATABASE_URL).
Set PYTHONPATH to worker or api and pass worker/api respectively.
"""
import sys
from unittest.mock import patch
from app import db

if sys.argv[1] == 'worker':
    from app.tasks import _upsert_assets
    port = {'port':443,'protocol':'tcp','state':'open','service':'https','product':'Camera','version':'1',
            'scripts':[{'id':'http-title','output':'<b>camera</b>'}]}
    host = {'ip':'192.0.2.10','camera_suggested':False,'os_guess':'Linux','scan_profile':'detailed','ports':[port]}
    assert _upsert_assets(1,[host]) == 1
    a=db.query('SELECT * FROM ip_assets WHERE ip = %s',('192.0.2.10',),one=True)
    assert a['discovery_evidence']['ports'][0]['scripts'][0]['output']=='<b>camera</b>'
    assert a['discovery_checked_at']
    host.update(os_guess=None,scan_profile='quick',ports=[])
    _upsert_assets(2,[host])
    a=db.query('SELECT * FROM ip_assets WHERE ip = %s',('192.0.2.10',),one=True)
    assert a['os_guess'] is None
    assert db.query('SELECT state FROM asset_ports WHERE asset_id = %s',(a['id'],),one=True)['state']=='stale'
    host['ports']=[port];_upsert_assets(3,[host])
    p=db.query('SELECT * FROM asset_ports WHERE asset_id = %s',(a['id'],),one=True)
    assert p['state']=='open' and p['last_job_id']==3
    print('PASS worker evidence persistence, stale marking, OS clearing, port reappearance')
else:
    db.init_pool()
    from pydantic import ValidationError
    from app.routers import scans, assets
    try:
        scans.ScanRequest(target='192.0.2.0/24',profile='--script=all')
        raise AssertionError('invalid profile accepted')
    except ValidationError: pass
    principal={'actor':'test','id':None}
    with patch.object(scans,'_enqueue_subnet_task'),patch.object(scans,'audit'):
        job=scans.create_scan(scans.ScanRequest(target='192.0.2.0/24',profile='detailed'),principal)
    assert job['profile']=='detailed'
    assert scans.get_scan(job['id'],principal)['profile']=='detailed'
    assert scans.list_scans(50,0,principal)['items'][0]['profile']=='detailed'
    aid=db.query('SELECT id FROM ip_assets WHERE ip = %s',('192.0.2.10',),one=True)['id']
    a=assets.get_asset(aid,principal)
    assert a['discovery_evidence']['scan_profile']=='quick'
    assert a['ports'][0]['last_job_id']==3
    db.query(assets.SELECT_ASSETS+' GROUP BY a.id')
    print('PASS API profile validation, persistence, list/detail, evidence API and service rollup SQL')
