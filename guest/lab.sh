#!/usr/bin/env bash
# Build the analysis guest: isolated libvirt network, unattended Windows Server 2022,
# Python, Sysmon and the BLACKICE agent, then a "clean" snapshot.
#
#   guest/lab.sh <server-2022.iso> <folder-for-the-vm-disk>
#
# Running it downloads Python (python.org) and Sysmon (Microsoft Sysinternals), and accepts
# the Windows evaluation and Sysmon license terms inside the guest.
set -euo pipefail

iso=${1:?usage: lab.sh <server-2022.iso> <disk-folder>}
folder=${2:?usage: lab.sh <server-2022.iso> <disk-folder>}
here=$(cd "$(dirname "$0")" && pwd)
home=${BLACKICE_HOME:-$HOME/.local/share/blackice}
name=blackice-win
virsh() { command virsh -c qemu:///system "$@"; }

[[ -f $iso ]] || { echo "No such ISO: $iso" >&2; exit 1; }
for tool in x86_64-w64-mingw32-gcc i686-w64-mingw32-gcc virt-install xorrisofs unzip curl setfacl; do
  command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }
done
if virsh dominfo "$name" >/dev/null 2>&1; then
  echo "A VM called $name already exists; remove it first." >&2
  exit 1
fi

umask 077
work=$(mktemp -d)
cache=$home/cache
mkdir -p "$work/cd" "$cache" "$folder"
folder=$(cd "$folder" && pwd)
iso=$(realpath "$iso")

# Never leave the password on disk, or a half-built disk behind.
cleanup() {
  rm -rf "$work"
  if ! virsh dominfo "$name" >/dev/null 2>&1; then
    rm -f "$folder/blackice-setup.iso"
    [[ -z ${created:-} ]] || rm -f "$folder/$name.qcow2"
  elif [[ -f $folder/blackice-setup.iso ]]; then
    echo "Note: $folder/blackice-setup.iso holds the guest password. Delete it once the VM is removed." >&2
  fi
}
trap cleanup EXIT

# libvirt runs guests as its own user, which needs to pass through every folder on the way.
allow_traverse() {
  local dir=$1
  while [[ $dir != / ]]; do
    if ! getfacl -pe "$dir" 2>/dev/null | grep -qE '^(user:libvirt-qemu:..x|other::..x)'; then
      echo "Allowing libvirt-qemu to pass through $dir (undo: setfacl -x u:libvirt-qemu '$dir')"
      if [[ -O $dir ]]; then
        setfacl -m u:libvirt-qemu:x "$dir"
      else
        sudo setfacl -m u:libvirt-qemu:x "$dir"
      fi
    fi
    dir=$(dirname "$dir")
  done
}

while true; do
  read -rsp "Choose an Administrator password for the guest (12+ characters, mixed): " password
  echo
  read -rsp "Repeat it: " again
  echo
  # Windows rejects weaker ones in the middle of the install, so check here.
  if [[ $password != "$again" ]]; then echo "They differ. Try again."
  elif [[ ${#password} -lt 12 || ! $password =~ [A-Z] || ! $password =~ [a-z] || ! $password =~ [0-9] ]]; then
    echo "Use 12 or more characters with upper case, lower case and a digit."
  else break; fi
done
token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')

xml=${password//&/\&amp;}
xml=${xml//</\&lt;}
xml=${xml//>/\&gt;}

cat > "$work/cd/autounattend.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"
          xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Active>true</Active><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall><OSImage>
        <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>2</Value></MetaData></InstallFrom>
        <InstallTo><DiskID>0</DiskID><PartitionID>1</PartitionID></InstallTo>
      </OSImage></ImageInstall>
      <UserData><AcceptEula>true</AcceptEula></UserData>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAccounts>
        <AdministratorPassword><Value>$xml</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled><Username>Administrator</Username>
        <Password><Value>$xml</Value><PlainText>true</PlainText></Password>
        <LogonCount>999</LogonCount>
      </AutoLogon>
      <OOBE><HideEULAPage>true</HideEULAPage></OOBE>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <CommandLine>powershell -NoProfile -ExecutionPolicy Bypass -Command "\$d = (Get-Volume -FileSystemLabel BLACKICE).DriveLetter; &amp; (\$d + ':\\setup.ps1') -Token $token"</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
XML

if [[ -n ${LAB_DRY_RUN:-} ]]; then
  cp "$work/cd/autounattend.xml" "$folder/autounattend.dry-run.xml"
  echo "Wrote $folder/autounattend.dry-run.xml"
  exit 0
fi

# Ask for everything now, so the install can run unattended.
echo "Next, sudo needs your own Linux password: to redirect the guest's DNS and HTTP to the"
echo "simulator until the next reboot, and to let libvirt reach the VM folder."
sudo "$here/redirect.sh"
allow_traverse "$folder"
allow_traverse "$(dirname "$iso")"

# Downloads are kept, so a second attempt does not fetch them again.
fetch() {
  unzip -tq "$cache/$1" >/dev/null 2>&1 && return
  echo "Downloading $1"
  curl -fL --progress-bar -o "$cache/$1.part" "$2"
  mv "$cache/$1.part" "$cache/$1"
}
fetch python.zip https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip
fetch sysmon.zip https://download.sysinternals.com/files/Sysmon.zip
unzip -q "$cache/python.zip" -d "$work/cd/python"
# Unpack everything: the capitalisation of names in this archive is not fixed.
unzip -qo "$cache/sysmon.zip" -d "$work/cd"
if [[ -z $(find "$work/cd" -maxdepth 1 -iname sysmon64.exe) ]]; then
  echo "Sysmon64.exe is not in the download. The archive holds:" >&2
  unzip -Z1 "$cache/sysmon.zip" >&2
  exit 1
fi
x86_64-w64-mingw32-gcc -O2 -s -municode "$here/tracer.c" -o "$work/cd/tracer64.exe"
i686-w64-mingw32-gcc -O2 -s -municode "$here/tracer.c" -o "$work/cd/tracer32.exe"
cp "$here"/{setup.ps1,blackice_agent.py,sysmon.xml} "$work/cd/"
xorrisofs -quiet -J -r -V BLACKICE -o "$folder/blackice-setup.iso" "$work/cd"

virsh net-info blackice-isolated >/dev/null 2>&1 || virsh net-define "$here/isolated-network.xml"
virsh net-list --name | grep -qx blackice-isolated || virsh net-start blackice-isolated

# BIOS boot, SATA and e1000e need no extra drivers and allow live snapshots.
[[ ! -e $folder/$name.qcow2 ]] || { echo "$folder/$name.qcow2 already exists; move it first." >&2; exit 1; }
qemu-img create -q -f qcow2 "$folder/$name.qcow2" 40G
created=1
virt-install --connect qemu:///system --name "$name" --osinfo win2k22 --memory 4096 --vcpus 4 \
  --import --boot hd,cdrom \
  --disk "path=$folder/$name.qcow2,bus=sata" \
  --disk "path=$iso,device=cdrom" \
  --disk "path=$folder/blackice-setup.iso,device=cdrom" \
  --network network=blackice-isolated,model=e1000e,mac=52:54:00:b1:ce:01 \
  --graphics spice,clipboard.copypaste=no,filetransfer.enable=no --noautoconsole

cat > "$home/lab.env" <<ENV
BLACKICE_AGENT_TOKEN=$token
BLACKICE_DOMAIN=$name
BLACKICE_DNS_PORT=10053
BLACKICE_HTTP_PORT=10080
ENV

echo "Installing Windows. This usually takes 20 to 40 minutes; watch it in virt-manager."
for _ in $(seq 360); do
  if curl -fs -m 3 -H "x-token: $token" http://10.66.0.10:8777/ping >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 10
done
[[ -n ${ready:-} ]] || { echo "The agent did not answer within an hour; check the VM console." >&2; exit 1; }

# Remove the media holding the password before the snapshot is taken.
for target in $(virsh domblklist "$name" --details | awk '$2 == "cdrom" {print $3}'); do
  virsh change-media "$name" "$target" --eject --live --config --force
done
rm -f "$folder/blackice-setup.iso"
virsh snapshot-create-as "$name" clean

echo "Ready. The agent token is in $home/lab.env"
