import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH=Path(__file__).resolve().parents[1] / 'agent' / 'tp3_pipeline.py'
spec=importlib.util.spec_from_file_location('tp3',PATH)
tp3=importlib.util.module_from_spec(spec)
spec.loader.exec_module(tp3)


class TP3Tests(unittest.TestCase):
    def test_exact_versions_and_unknown_ranges(self):
        self.assertTrue(tp3.affected_version('2.4.49','2.4.49'))
        self.assertFalse(tp3.affected_version('2.4.51','2.4.49'))
        self.assertIsNone(tp3.affected_version('2.4.49','<= 2.4.49'))

    def test_nmap_per_host_not_cross_contaminated(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'nmap.txt'
            path.write_text('Nmap scan report for 172.20.0.10\nHost is up.\n80/tcp open http\n'
                            'Nmap scan report for 172.20.0.11\nHost is up.\n80/tcp closed http\n'
                            'Nmap done: 2 IP addresses (2 hosts up) scanned in 3 seconds\n')
            results, complete=tp3.parse_nmap(path)
            self.assertTrue(complete)
            self.assertEqual(results['172.20.0.10'],'open')
            self.assertEqual(results['172.20.0.11'],'closed')

    def test_urgency_and_unknowns(self):
        self.assertEqual(tp3.classification(True,True,True,True,2)[1],'critique')
        self.assertEqual(tp3.classification(True,True,True,False,4)[1],'critique')
        self.assertEqual(tp3.classification(True,True,True,False,3)[1],'eleve')
        self.assertEqual(tp3.classification(True,False,True,False,3)[1],'moyen')
        self.assertEqual(tp3.classification(True,True,False,False,3)[1],'faible')
        self.assertEqual(tp3.classification(True,True,None,True,4)[0],'a_verifier')

    def test_reviewed_negative_requires_file(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/'results/tp3').mkdir(parents=True)
            (root/'results/level1').mkdir(parents=True)
            evidence_file=root/'results/level1/checked.txt'
            payload={'findings':[{'cve':'CVE-2021-41773','machine':'web-legacy-01','exploitable':False,
                                  'source':'results/level1/checked.txt','justification':'manual lab configuration review'}]}
            (root/'results/tp3/validated_findings.json').write_text(json.dumps(payload))
            with patch.object(tp3,'ROOT',root),patch.object(tp3,'OUT',root/'results/tp3'):
                self.assertEqual(tp3.reviewed_verdict('CVE-2021-41773','web-legacy-01'),(None,None))
                evidence_file.write_text('reviewed configuration proof')
                value,record=tp3.reviewed_verdict('CVE-2021-41773','web-legacy-01')
                self.assertFalse(value)
                self.assertIn('checked.txt',record['source'])

    def test_full_pipeline_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for folder in ('veille/instantane','cmdb','results/level1','results/tp3','agent','tickets/tp3'):
                (root/folder).mkdir(parents=True,exist_ok=True)
            (root/'veille/instantane/alerte-001.json').write_text(json.dumps({'id':'ALERTE-001','cve':'CVE-2021-41773','produit':'apache httpd','versions_affectees':'2.4.49','kev':True,'epss':0.94}))
            (root/'cmdb/cmdb.csv').write_text('nom,ip,zone,service,version_declaree,criticite,contact,fenetre_maintenance\nweb-front-01,172.20.0.10,dmz,apache httpd,2.4.49,4,web,Tuesday\nweb-legacy-01,172.20.0.11,dmz,apache httpd,2.4.49,2,web,Saturday\napp-01,172.21.0.10,interne,apache httpd,2.4.49,3,app,Wednesday\n')
            (root/'results/level1/nmap_dmz.txt').write_text('Nmap scan report for 172.20.0.10\n80/tcp open http\nNmap scan report for 172.20.0.11\n80/tcp open http\nNmap done: 2 IP addresses\n')
            (root/'results/level1/nuclei_172.20.0.10.jsonl').write_text(json.dumps({'template-id':'CVE-2021-41773','host':'http://172.20.0.10'})+'\n')
            (root/'results/level1/checked.txt').write_text('Apache options checked by lab owner: denial verified')
            (root/'results/tp3/validated_findings.json').write_text(json.dumps({'findings':[{'cve':'CVE-2021-41773','machine':'web-legacy-01','exploitable':False,'source':'results/level1/checked.txt','justification':'manual review'}]}))
            (root/'agent/tp3_ticket.schema.json').write_text((PATH.parent/'tp3_ticket.schema.json').read_text())
            with patch.object(tp3,'ROOT',root),patch.object(tp3,'OUT',root/'results/tp3'),patch.object(tp3,'TICKETS',root/'tickets/tp3'),patch.object(tp3,'ALERT_DIR',root/'veille/instantane'),patch.object(tp3,'CMDB_PATH',root/'cmdb/cmdb.csv'),patch.object(tp3,'SCAN_DIR',root/'results/level1'),patch.object(tp3,'SCHEMA_PATH',root/'agent/tp3_ticket.schema.json'),patch.object(tp3,'docker_inventory',return_value=({},'offline')):
                run=tp3.pipeline(no_llm=True)
                self.assertEqual(run['tickets'],2)
                self.assertEqual(run['blocked'],1)
                files=list((root/'tickets/tp3').glob('*.json'))
                self.assertEqual(len(files),2)
                self.assertEqual({json.loads(p.read_text())['urgence'] for p in files},{'critique','faible'})

    def test_nuclei_empty_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(tp3,'SCAN_DIR',Path(d)),patch.object(tp3,'ROOT',Path(d)):
                path=Path(d)/'nuclei_172.20.0.10.jsonl'
                path.write_text('')
                verdict,ev=tp3.parse_nuclei('172.20.0.10','CVE-2021-41773')
                self.assertIsNone(verdict)
                path.write_text(json.dumps({'template-id':'CVE-2021-41773','host':'http://172.20.0.10'})+'\n')
                self.assertTrue(tp3.parse_nuclei('172.20.0.10','CVE-2021-41773')[0])

if __name__=='__main__':
    unittest.main()
