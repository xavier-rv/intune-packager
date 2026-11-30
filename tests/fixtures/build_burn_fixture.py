"""Genera tests/fixtures/burn_bundle.exe: un bundle WiX Burn v3 de prueba con la misma
estructura que un instalador real con asistente .NET propio (como ATLAS.ti):

  motor PE + sección .wixburn | contenedor UX (manifiesto + asistente) | contenedor adjunto
  Cadena: MbaPrereq (EXE, permanente) · WebView2 (EXE, permanente) · ContosoInstaller (MSI + CAB)

Requiere x86_64-w64-mingw32-gcc y gcab (solo para regenerar el fixture; no para los tests).
    python tests/fixtures/build_burn_fixture.py
"""
import struct
import subprocess
import tempfile
import uuid
from pathlib import Path

HERE = Path(__file__).parent
BUNDLE_ID = uuid.UUID("3d1c9a52-7b61-4c2e-9a77-0f1e2d3c4b5a")

STUB_C = r"""
#include <stdio.h>
/* Cabecera Burn: magic, versión, GUID, stub, checksum, firma(2), formato, contenedores, tamaños */
__attribute__((section(".wixburn"), used))
const unsigned int wixburn[16] = { 0x00f14300, 2, 0,0,0,0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0 };
int main(void) { puts("Burn engine stub (prueba)"); return 0; }
"""

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<BurnManifest xmlns="http://schemas.microsoft.com/wix/2008/Burn">
  <Log PathVariable="WixBundleLog" Prefix="Contoso_Suite" Extension=".log" />
  <Variable Id="InstallFolder" Value="[ProgramFiles64Folder]Contoso\\Suite 5" Type="string" Hidden="no" Persisted="yes" />
  <Variable Id="EulaVersion" Value="" Type="string" Hidden="no" Persisted="yes" />
  <UX>
    <Payload Id="BootstrapperCore.config" FilePath="BootstrapperCore.config" FileSize="120" Packaging="embedded" SourcePath="u0" />
    <Payload Id="ContosoBA.dll" FilePath="ContosoBA.dll" FileSize="64" Packaging="embedded" SourcePath="u1" />
  </UX>
  <Container Id="WixAttachedContainer" FileSize="0" Hash="" FilePath="ContosoSuite.exe" AttachedIndex="1" Attached="yes" Primary="yes" />
  <Payload Id="NetFxPrereq" FilePath="redist\\NDP48-x86-x64-AllOS-ENU.exe" FileSize="{a0}" Packaging="embedded" SourcePath="a0" Container="WixAttachedContainer" />
  <Payload Id="WebView2" FilePath="MicrosoftEdgeWebView2RuntimeInstallerX64.exe" FileSize="{a1}" Packaging="embedded" SourcePath="a1" Container="WixAttachedContainer" />
  <Payload Id="ContosoInstaller.msi" FilePath="ContosoInstaller.msi" FileSize="{a2}" Packaging="embedded" SourcePath="a2" Container="WixAttachedContainer" />
  <Payload Id="cab1.cab" FilePath="cab1.cab" FileSize="{a3}" Packaging="embedded" SourcePath="a3" Container="WixAttachedContainer" />
  <Payload Id="Online" FilePath="online\\extra.msi" FileSize="10" Packaging="download" DownloadUrl="https://example.invalid/extra.msi" />
  <Registration Id="{{3D1C9A52-7B61-4C2E-9A77-0F1E2D3C4B5A}}" ExecutableName="ContosoSuite.exe" PerMachine="yes" Version="5.1.0.100">
    <Arp Register="yes" DisplayName="Contoso Suite 5" DisplayVersion="5.1.0.100" Publisher="Contoso Software GmbH" />
  </Registration>
  <Chain>
    <ExePackage Id="MbaPrereq" Cache="no" PerMachine="yes" Permanent="yes" Vital="yes" InstallArguments="/q /norestart">
      <PayloadRef Id="NetFxPrereq" />
    </ExePackage>
    <ExePackage Id="MicrosoftEdgeWebView2RuntimeInstallerX64.exe" PerMachine="yes" Permanent="yes" Vital="yes" InstallArguments="/silent /install">
      <PayloadRef Id="WebView2" />
    </ExePackage>
    <MsiPackage Id="ContosoInstaller" Cache="yes" PerMachine="yes" Permanent="no" Vital="yes" ProductCode="{{11111111-2222-3333-4444-555555555555}}" Language="1033" Version="2.5.1" UpgradeCode="{{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}">
      <MsiProperty Id="INSTALLFOLDER" Value="[InstallFolder]" />
      <MsiProperty Id="ARPSYSTEMCOMPONENT" Value="1" />
      <MsiProperty Id="SOURCEDIR" Value="[WixBundleOriginalSourceFolder]" />
      <PayloadRef Id="ContosoInstaller.msi" />
      <PayloadRef Id="cab1.cab" />
    </MsiPackage>
    <MsiPackage Id="OnlineExtra" Permanent="no" Vital="no" ProductCode="{{22222222-2222-3333-4444-555555555555}}" Version="1.0">
      <PayloadRef Id="Online" />
    </MsiPackage>
  </Chain>
</BurnManifest>
"""


def gcab(out: Path, folder: Path, names: list[str]) -> bytes:
    subprocess.run(["gcab", "-c", "-z", str(out)] + names, cwd=folder, check=True)
    return out.read_bytes()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "stub.c").write_text(STUB_C)
        subprocess.run(["x86_64-w64-mingw32-gcc", "-Os", "-s", "stub.c", "-o", "stub.exe"], cwd=tmp, check=True)
        stub = bytearray((tmp / "stub.exe").read_bytes())

        att = tmp / "att"
        att.mkdir()
        payloads = {
            "a0": (HERE / "plain.exe").read_bytes(),
            "a1": (HERE / "nsis_setup.exe").read_bytes(),
            "a2": (HERE / "sample.msi").read_bytes(),
            "a3": b"MSCF-simulado " * 5000,
        }
        for n, data in payloads.items():
            (att / n).write_bytes(data)
        attached = gcab(tmp / "att.cab", att, list(payloads))

        ux = tmp / "ux"
        ux.mkdir()
        manifest = MANIFEST.format(**{k: len(v) for k, v in payloads.items()})
        (ux / "0").write_text(manifest, encoding="utf-8")
        (ux / "u0").write_text('<configuration><wix.bootstrapper><host assemblyName="ContosoBA" /></wix.bootstrapper></configuration>')
        (ux / "u1").write_bytes(b"MZ ContosoBA managed bootstrapper")
        uxcab = gcab(tmp / "ux.cab", ux, ["0", "u0", "u1"])

        pos = stub.find(struct.pack("<II", 0x00F14300, 2))
        assert pos > 0, "no se encontró la sección .wixburn"
        struct.pack_into("<16s", stub, pos + 8, BUNDLE_ID.bytes_le)
        struct.pack_into("<I", stub, pos + 24, len(stub))                 # tamaño del motor
        struct.pack_into("<II", stub, pos + 40, 1, 2)                       # formato CAB, 2 contenedores
        struct.pack_into("<II", stub, pos + 48, len(uxcab), len(attached))  # tamaños
        out = HERE / "burn_bundle.exe"
        out.write_bytes(bytes(stub) + uxcab + attached)
        print(f"{out} ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
