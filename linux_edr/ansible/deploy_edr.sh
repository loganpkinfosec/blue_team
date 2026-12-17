#!/usr/bin/env bash
# Deploys the Linux EDR to the sensors. Run it as yourself; it uses sudo. (written by Claude)
#   deploy_edr.sh 'wss://gaia:8080/hook/<token>'    kp.ko, plus kp_ship sending to that webhook
#   deploy_edr.sh                                   kp.ko only (kp_ship is left as it is)
# To also load kp at every boot, add -e edr_load_at_boot=true to the ansible-playbook command below.
set -e
cd /

# ansibleuser can't read /home/user, so it runs a copy in /opt
sudo rm -rf /opt/ansible/playbooks/linux_edr
sudo cp -r /home/user/behemoth/linux_edr /opt/ansible/playbooks/linux_edr

# the webhook URI (in a file, so the token isn't on a command line) and the SIEM's self-signed cert, for kp_ship
echo "edr_webhook_uri: '$1'" | sudo tee /opt/ansible/playbooks/linux_edr/ansible/webhook.yml > /dev/null
sudo cp /home/user/siem/fro_crew/siem_workspace/deploy/certs/gaia.crt /opt/ansible/playbooks/linux_edr/ansible/files/siem_ca.crt

sudo chown -R ansibleuser:ansibleuser /opt/ansible/playbooks/linux_edr

# all sensors
sudo -u ansibleuser -H ansible-playbook -i /opt/ansible/inventory --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt -e @/opt/ansible/playbooks/linux_edr/ansible/webhook.yml -e edr_webhook_ca=siem_ca.crt /opt/ansible/playbooks/linux_edr/ansible/Deploy_Linux_EDR.yml

# one sensor (Houston): comment out the line above and uncomment this one
# sudo -u ansibleuser -H ansible-playbook -i /opt/ansible/inventory --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt -e @/opt/ansible/playbooks/linux_edr/ansible/webhook.yml -e edr_webhook_ca=siem_ca.crt /opt/ansible/playbooks/linux_edr/ansible/Deploy_Linux_EDR.yml --limit sensor-huston.meneses.law
