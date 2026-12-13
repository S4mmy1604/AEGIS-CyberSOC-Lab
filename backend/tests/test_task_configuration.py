"""Task XML preparation only; no task registration or exporter execution."""

import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which('powershell.exe')


@unittest.skipUnless(POWERSHELL, 'Windows PowerShell required for task XML preparation')
class TaskConfigurationTests(unittest.TestCase):
    def test_disabled_minute_task_preserves_explicit_checkpoint_without_password(self):
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run([
                POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                '-File', str(ROOT / 'backend/tests/task_harness.ps1'),
                '-TaskScript', str(ROOT / 'scripts/windows/prepare-exporter-task.ps1'),
                '-TestRoot', folder,
            ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            root = ET.parse(Path(folder) / 'task.xml').getroot()
            ns = {'t': 'http://schemas.microsoft.com/windows/2004/02/mit/task'}
            def value(path):
                return root.find(path, ns).text
            self.assertEqual(value('t:Settings/t:Enabled'), 'false')
            self.assertEqual(value('t:Settings/t:MultipleInstancesPolicy'), 'IgnoreNew')
            self.assertEqual(value('t:Triggers/t:TimeTrigger/t:Repetition/t:Interval'), 'PT1M')
            self.assertEqual(value('t:Principals/t:Principal/t:LogonType'), 'InteractiveToken')
            self.assertEqual(value('t:Principals/t:Principal/t:RunLevel'), 'HighestAvailable')
            self.assertTrue(value('t:Principals/t:Principal/t:UserId').startswith('S-1-'))
            arguments = value('t:Actions/t:Exec/t:Arguments')
            self.assertIn('-CheckpointPath "' + str((Path(folder) / 'checkpoint.json').resolve()) + '"', arguments)
            self.assertIn(r'\\VBOXSVR\AEGIS-Transfer', arguments)
            self.assertNotIn('password', arguments.lower())
            self.assertIn('WindowsPowerShell', value('t:Actions/t:Exec/t:Command'))
