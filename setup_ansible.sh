/usr/bin/apt update -y

/usr/bin/apt install ansible -y

/usr/bin/mkdir /opt/ansible
/usr/bin/mkdir /opt/ansible/playbooks
/usr/bin/mkdir /opt/ansible/inventory

/usr/bin/useradd ansibleuser

/usr/bin/chown ansibleuser:ansibleuser /opt/ansible -R
/usr/bin/chmod 700 /opt/ansible -R
/usr/bin/ansible-config init --disabled > /opt/ansible/ansible.cfg

(crontab -u ansibleuser -l 2>/dev/null; cat <<'EOF'

# Upgrade Every Night At Midnight
0 0 * * * ansible-playbook -i /opt/ansible/inventory/Rapid7_Sensors.yml /opt/ansible/playbooks/Upgrade_Packages.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt

# Upgrade And Restart Midnight On Saturday
0 0 * * 6 /usr/bin/ansible-playbook -i /opt/ansible/inventory/Rapid7_Sensors.yml /opt/ansible/playbooks/Reboot_And_Upgrade_Machines.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt
EOF
) | crontab -u ansibleuser -

echo 'Ansible' > /etc/hostname
/usr/bin/hostname -F /etc/hostname
if /usr/bin/grep -q '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
  /usr/bin/sed -i 's/^127\.0\.1\.1[[:space:]].*/127.0.1.1 Ansible/' /etc/hosts
else
  echo '127.0.1.1 Ansible' >> /etc/hosts
fi
/usr/bin/cat >> /etc/hosts <<'EOF'
10.240.10.171 rapid7-sensor-dallas.meneses.law
10.200.10.171 rapid7-sensor-austin.meneses.law
10.230.10.171 rapid7-sensor-huston.meneses.law
10.210.10.171 rapid7-charlotte-sensor.meneses.law
EOF
