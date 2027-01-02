# Example

## CrowdSec and Traefik as binaries in a VM

This example shows the plugin without containers: Traefik, CrowdSec and whoami run as systemd services in a Debian 11 virtual machine. Vagrant creates and configures the VM.

You need a Linux host with KVM, free ports 80 and 8081, and about 2 GB of memory for the VM. The commands below are for Debian or Ubuntu.

### Install vagrant

##### On linux

```bash
curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo tee /usr/share/keyrings/hashicorp-archive-keyring.asc
echo "deb [ signed-by=/usr/share/keyrings/hashicorp-archive-keyring.asc ] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
sudo apt-get update && sudo apt-get install vagrant
```

### Install libvirt

```bash
sudo apt install -y qemu-kvm virt-manager libvirt-daemon-system virtinst libvirt-clients bridge-utils
sudo systemctl enable --now libvirtd
sudo systemctl start libvirtd
sudo usermod -aG kvm $USER
sudo usermod -aG libvirt $USER
```

### Install the plugin vagrant-libvirt

Vagrant plugins are installed per user. The commands below run Vagrant with `sudo`, which forwarding port 80 needs, so install the plugin with `sudo` too.

```bash
sudo vagrant plugin install vagrant-libvirt
```

#### Start the VM

Run the `vagrant` commands from `examples/binary-vm`.

```bash
sudo vagrant up --provider=libvirt
```

#### Check that it works

```bash
curl -i http://localhost:80/test
```

You should get a 200 from whoami. The dashboard is on http://localhost:8081/dashboard/

`X-Real-Ip` in the response is your IP as the plugin sees it. Ban it (replace `10.0.0.20`), and the same request returns 403 within 60 seconds:

```bash
sudo vagrant ssh -c "sudo cscli decisions add --ip 10.0.0.20 -d 10m"
```

If something fails, read `/var/log/traefik/traefik.log` in the VM.

#### Destroy the VM

```bash
sudo vagrant destroy -f
```

#### SSH in the VM

```bash
sudo vagrant ssh
```

### Context

Traefik is installed as a systemd service.
It is configured with the dashboard activated and listening on port 8081 and port 80 for the web.

`files/traefik/traefik.yml` loads the plugin from the Traefik plugin catalog (`experimental.plugins.bouncer`, pinned release). Traefik downloads it at startup into `/etc/traefik/plugins-storage`, so the VM needs outbound access to plugins.traefik.io.

Crowdsec is started and listening on port 8080, inside the VM only.
Certificates are generated on the provision step of vagrant.

Whoami is installed as a systemd service.
It is configured to listen on port 9000.

Whoami is accessible from traefik on port 80 at any domain and path

For example: curl http://localhost:80/test

The plugin validates CrowdSec's server certificate with the CA (`lapiTlsCertificateAuthorityFile`) and authenticates to the CrowdSec Local API with a client certificate (`lapiTlsClientCertificateFile` and `lapiTlsClientKeyFile`), see `files/traefik/conf/whoami.yml`.
