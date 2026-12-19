import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import xml.etree.ElementTree as ET
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "worker"))
from app import nmap_runner as n
from app.scan_profiles import profile_options, IDENTIFICATION_SCRIPTS

XML = """<nmaprun><host><status state="up" reason="syn-ack"/>
<address addr="192.0.2.10" addrtype="ipv4"/><os><osmatch name="Linux" accuracy="95"/></os>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="Camera" version="1" tunnel="ssl" extrainfo="test"><cpe>cpe:/test</cpe></service>
<script id="http-title" output="&lt;script&gt;untrusted&lt;/script&gt;"/></port></ports>
</host><runstats><finished exit="success"/></runstats></nmaprun>"""

class DiscoveryTests(unittest.TestCase):
    def test_profiles(self):
        self.assertEqual(profile_options("quick")["ports"], "top-100")
        self.assertEqual(profile_options("detailed")["ports"], "top-1000")
        self.assertEqual(profile_options("detailed")["scripts"], IDENTIFICATION_SCRIPTS)
        with self.assertRaises(ValueError): profile_options("--script=all")

    def test_xml_evidence(self):
        h=n._hosts_from_root(ET.fromstring(XML),70)[0]
        self.assertEqual(h["os_accuracy"],95)
        self.assertEqual(h["up_reason"],"syn-ack")
        self.assertEqual(h["ports"][0]["scripts"][0]["output"],"<script>untrusted</script>")
        self.assertEqual(h["ports"][0]["cpe"],["cpe:/test"])
        self.assertEqual(h["ports"][0]["tunnel"],"ssl")

    def test_low_confidence_hidden(self):
        self.assertIsNone(n._hosts_from_root(ET.fromstring(XML),99)[0]["os_guess"])

    def test_scripts_bounded(self):
        root=ET.fromstring(XML);root.find("host/ports/port/script").set("output","x"*20000)
        self.assertEqual(len(n._hosts_from_root(root)[0]["ports"][0]["scripts"][0]["output"]),8192)

    def test_detailed_commands_and_merge(self):
        with patch.object(n,"_run",side_effect=[ET.fromstring(XML),ET.fromstring(XML)]) as run:
            h=n.version_detect(["192.0.2.10"],"4","top-1000",25,1200,True,scripts=IDENTIFICATION_SCRIPTS)
        first,second=[c.args[0] for c in run.call_args_list]
        self.assertIn("1000",first);self.assertIn("-O",first)
        self.assertIn(IDENTIFICATION_SCRIPTS,second);self.assertIn("30s",second)
        self.assertTrue(h[0]["ports"][0]["scripts"])

    def test_unprivileged_quick(self):
        with patch.object(n,"_run",side_effect=[ET.fromstring(XML),ET.fromstring(XML)]) as run:
            n.version_detect(["192.0.2.10"],"3","top-100",25,1200,True,False)
        for c in run.call_args_list:
            self.assertIn("-sT",c.args[0]);self.assertNotIn("-O",c.args[0]);self.assertNotIn("--script",c.args[0])

    def test_no_64_port_truncation(self):
        root=ET.fromstring(XML);ports=root.find("host/ports")
        for i in range(1000,1070):
            port=ET.SubElement(ports,"port",protocol="tcp",portid=str(i));ET.SubElement(port,"state",state="open")
        with patch.object(n,"_run",side_effect=[root,ET.fromstring(XML)]) as run:
            n.version_detect(["192.0.2.10"],"4","top-1000",25,1200)
        args=run.call_args_list[1].args[0]
        self.assertIn("1069",args[args.index("-p")+1])

    def test_reject_failed_and_partial_runs(self):
        for xml,code in [(XML,1),("<nmaprun/>",0),(XML.replace('exit="success"','exit="error"'),0)]:
            def fake(args,**kwargs):
                Path(args[2]).write_text(xml)
                from subprocess import CompletedProcess
                return CompletedProcess(args,code,"","")
            with patch.object(n.subprocess,"run",side_effect=fake):
                with self.assertRaises(n.NmapError): n._run(["-sn","192.0.2.0/24"],1)

    def test_raw_socket_fallback(self):
        with patch.object(n,"_run",side_effect=[n.NmapError("RAW_SOCKETS: denied"),ET.fromstring(XML)]):
            hosts,reliable=n.discover("192.0.2.0/24","3",1)
        self.assertFalse(reliable);self.assertEqual(len(hosts),1)

    def test_untrusted_discovery_reason(self):
        self.assertEqual(n._hosts_from_root(ET.fromstring(XML.replace('reason="syn-ack"','reason="admin-prohibited"')),trusted_only=True),[])

if __name__ == "__main__": unittest.main()
