/usr/bin/apt update -y

/usr/bin/apt install ansible -y

/usr/bin/mkdir /opt/ansible
/usr/bin/mkdir /opt/ansible/playbooks
/usr/bin/mkdir /opt/ansible/inventory
/usr/bin/mkdir /opt/ansible/secrets

# Users and passwords (Steps 2-4). Root needs a password: Step 17 removes sudo from the sudo group.
/usr/sbin/useradd -m -s /bin/bash ansibleuser
/usr/sbin/useradd -m -s /bin/bash management
/usr/sbin/chpasswd <<'EOF'
root:Crc76mqHu33QcsI
ansibleuser:6C40YnNf8FAXIcY
management:FBFpDMkSwW67gFA
EOF

/usr/bin/chown ansibleuser:ansibleuser /opt/ansible -R
/usr/bin/chmod 700 /opt/ansible -R
/usr/bin/ansible-config init --disabled > /opt/ansible/ansible.cfg

# Root crontab: upgrade this host nightly (Step 1)
( /usr/bin/crontab -u root -l 2>/dev/null; /usr/bin/cat <<'EOF'
# Upgrade Machine Every Day At Midnight
0 0 * * * /usr/bin/apt update -y && /usr/bin/apt full-upgrade -y
EOF
) | /usr/bin/crontab -u root -

# ansibleuser crontab: patch the sensors (Step 9)
( /usr/bin/crontab -u ansibleuser -l 2>/dev/null; /usr/bin/cat <<'EOF'

# Upgrade Every Night At Midnight
0 0 * * * /usr/bin/ansible-playbook -i /opt/ansible/inventory/Rapid7_Sensors.yml /opt/ansible/playbooks/Upgrade_Packages.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt

# Upgrade And Restart Midnight On Saturday
0 0 * * 6 /usr/bin/ansible-playbook -i /opt/ansible/inventory/Rapid7_Sensors.yml /opt/ansible/playbooks/Reboot_And_Upgrade_Machines.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt
EOF
) | /usr/bin/crontab -u ansibleuser -

/usr/bin/echo 'Ansible' > /etc/hostname
/usr/bin/hostname -F /etc/hostname
if /usr/bin/grep -q '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
  /usr/bin/sed -i 's/^127\.0\.1\.1[[:space:]].*/127.0.1.1 Ansible/' /etc/hosts
else
  /usr/bin/echo '127.0.1.1 Ansible' >> /etc/hosts
fi
/usr/bin/cat >> /etc/hosts <<'EOF'
10.240.10.171 rapid7-sensor-dallas.meneses.law
10.200.10.171 rapid7-sensor-austin.meneses.law
10.230.10.171 rapid7-sensor-huston.meneses.law
10.210.10.171 rapid7-charlotte-sensor.meneses.law
10.250.10.171 rapid7-denver-sensor.meneses.law
10.220.10.171 rapid7-orlando-sensor.meneses.law
EOF

/usr/bin/cat > /opt/ansible/playbooks/Remove_Not_Needed_Packages.yml <<'EOF'
- name: Execute
  hosts: all
  become: yes
  tasks:
    - name: Install deborphan and remove unneeded packages
      ansible.builtin.shell: "/usr/bin/apt install -y deborphan && for package in $(/usr/bin/deborphan); do /usr/bin/apt purge $package -y; done; /usr/bin/apt purge deborphan -y"

    - name: Remove Gstreamer
      ansible.builtin.shell: "/usr/bin/apt purge libgstreamer-plugins-bad1.0-0 -y"

    - name: Remove more unneeded packages
      ansible.builtin.shell: "/usr/bin/apt purge libswscale7 libswresample4 libpostproc57 libavutil58 libavformat60 libavfilter9 libavcodec-extra60 libavcodec-extra -y"

    - name: Autoremove unused packages
      ansible.builtin.apt:
        autoremove: yes
        purge: yes
EOF


/usr/bin/cat > /opt/ansible/playbooks/Fix_ICMP_Redirect.yml <<'EOF'
- name: Execute
  hosts: all
  become: yes
  tasks:
    - name: Modify All ICMP Values
      ansible.builtin.shell: "/usr/sbin/sysctl -a | /usr/bin/grep -i redirect | /usr/bin/grep -i net | /usr/bin/grep -i conf | /usr/bin/awk -F' = ' '{system(\"/usr/sbin/sysctl -w \" $1 \"=0\")}' | /usr/bin/tee -a /etc/sysctl.d/99-sysctl.conf; /usr/sbin/reboot now"
EOF

/usr/bin/cat > /opt/ansible/playbooks/Upgrade_Packages.yml <<'EOF'
- name: Perform a full system upgrade
  hosts: all
  become: yes
  tasks:
    - name: Update Packages From Repos
      ansible.builtin.apt:
        update_cache: yes

    - name: Perform a "apt full-upgrade -y"
      ansible.builtin.apt:
        upgrade: full

    - name: Autoremove unused packages
      ansible.builtin.apt:
        autoremove: yes
        purge: yes
EOF

/usr/bin/cat > /opt/ansible/playbooks/Remote_SSHD_Config.yml <<'EOF'
- name: My Play
  hosts: all
  tasks:
    - name: Copy a file
      ansible.builtin.copy:
        src: /home/ansibleuser/remote_SSHD_Configuation.txt
        dest: /etc/ssh/sshd_config
        validate: /usr/sbin/sshd -t -f %s

    - name: Modify SSHD_CONFIG File Permissons To CIS Benchmarks
      ansible.builtin.file:
        path: /etc/ssh/sshd_config
        owner: root
        group: root
        mode: "0600"

    - name: Restart SSH
      ansible.builtin.shell: "/usr/bin/systemctl restart ssh"

    - name: Restart SSHD
      ansible.builtin.shell: "/usr/bin/systemctl restart sshd"
EOF


/usr/bin/cat > /opt/ansible/inventory/Rapid7_Sensors.yml <<'EOF'
all:
  vars:
    ansible_user: ansibleuser_mgt
    ansible_become: true
    ansible_become_method: sudo
    ansible_python_interpreter: /usr/bin/python3
    ansible_ssh_private_key_file: /home/ansibleuser/.ssh/id_rsa
    ansible_become_pass: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      64363766343532656464623939393038643066333564336331356531326330633964343261666664
      3535346131333132363733373438303563353836353537350a633437663530323362393834643737
      35373831343862633936376634373764663330616362373262326163333866306164316438376165
      3061613134386639320a653431353964373636366238323930646430613431623735336635333830
      3462
  hosts:
    sensor-dallas.meneses.law:
      ansible_host: 10.240.10.171
      ansible_port: 22
    sensor-austin.meneses.law:
      ansible_host: 10.200.10.171
      ansible_port: 22
    sensor-huston.meneses.law:
      ansible_host: 10.230.10.171
      ansible_port: 22
    sensor-orlando-sensor.meneses.law:
      ansible_host: 10.220.10.171
      ansible_port: 22
    sensor-denver-sensor.meneses.law: 
      ansible_host: 10.250.10.171
      ansible_port: 22
    sensor-charlotte-sensor.meneses.law:
      ansible_host: 10.210.10.171
      ansible_port: 22
EOF

/usr/bin/printf '%s\n' '11s4wstgdFEW0Vv' > /opt/ansible/secrets/vault_password_Sensors.txt

/usr/bin/chown -R ansibleuser:ansibleuser /opt/ansible

/usr/bin/find /opt/ansible -type d -exec /usr/bin/chmod 700 {} +
/usr/bin/find /opt/ansible -type f -exec /usr/bin/chmod 600 {} +


# ---------- management SSH key and authorized_keys (Step 14). Must run before the sshd section. ----------
/usr/bin/install -d -o management -g management -m 700 /home/management/.ssh
/usr/bin/cat > /home/management/.ssh/id_ed25519 <<'EOF'
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABC7RnHmLj
gAUXdxJHO6Z2JMAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIEkj3Mh2jHGCP8EC
nddy+AQnMUcOSczlILfjlFVzl3MOAAAAoN7EFMVa06avc1TuHkKNJpcmrJEfPrw3vOvhWD
mvWrwwk8YeAxXXMv9IojYjf52PXPREVXL05dxSDnfBe0YPZvqKrE7y9BPM+Pv9TZ/Gedbj
j01Z2XNTetmQMLgEQ5XzdoNGaNB3vXNCfSCdagVO4wgwPQtI2QTI8OzekQclbV1LvOD0ut
qVrjQHpIATE6hwoUZZLi0UAe0vWaOwMfafDak=
-----END OPENSSH PRIVATE KEY-----
EOF
/usr/bin/echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEkj3Mh2jHGCP8ECnddy+AQnMUcOSczlILfjlFVzl3MO l.klein@HTX-lklein.local' > /home/management/.ssh/id_ed25519.pub
/usr/bin/cp /home/management/.ssh/id_ed25519.pub /home/management/.ssh/authorized_keys
/usr/bin/chown management:management /home/management/.ssh/id_ed25519 /home/management/.ssh/id_ed25519.pub /home/management/.ssh/authorized_keys
/usr/bin/chmod 600 /home/management/.ssh/id_ed25519 /home/management/.ssh/authorized_keys
/usr/bin/chmod 644 /home/management/.ssh/id_ed25519.pub


# ---------- SSHD install and /etc/ssh/sshd_config (Steps 12 and 13) ----------
/usr/bin/apt install ssh -y
/usr/bin/cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
/usr/bin/cat > /etc/ssh/sshd_config <<'EOF'
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers management
PasswordAuthentication no
PubkeyAuthentication yes
ChallengeResponseAuthentication no
UsePAM yes
# pam does that
PrintMotd no
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
/usr/bin/chown root:root /etc/ssh/sshd_config
/usr/bin/chmod 600 /etc/ssh/sshd_config
/usr/bin/install -d -m 755 /run/sshd
/usr/sbin/sshd -t && /usr/bin/systemctl enable --now ssh && /usr/bin/systemctl restart ssh


# ---------- /etc/sudoers (Step 17). Edits a copy; installs it only if visudo accepts it. ----------
/usr/bin/cp -a /etc/sudoers /root/sudoers.bak
/usr/bin/cp -a /etc/sudoers /root/sudoers.new
/usr/bin/sed -i -E 's/^(%(sudo|sudoers|admin)[[:space:]])/#\1/' /root/sudoers.new
/usr/bin/cat >> /root/sudoers.new <<'EOF'

management ALL=(root) /usr/bin/ansible-playbook -i /opt/ansible/inventory/Rapid7_Sensors.yml /opt/ansible/playbooks/Upgrade_Packages.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt
EOF
/usr/sbin/visudo -cf /root/sudoers.new && /usr/bin/install -o root -g root -m 0440 /root/sudoers.new /etc/sudoers && /usr/bin/rm /root/sudoers.new


# ---------- Checks ----------
/usr/bin/crontab -u root -l
/usr/bin/crontab -u ansibleuser -l
/usr/sbin/sshd -t && /usr/bin/echo 'sshd_config OK'
/usr/sbin/visudo -c
( cd /opt/ansible && /usr/bin/sudo -u ansibleuser /usr/bin/ansible-inventory -i /opt/ansible/inventory/Rapid7_Sensors.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt --graph )
( cd /opt/ansible && for pb in /opt/ansible/playbooks/*.yml; do /usr/bin/sudo -u ansibleuser /usr/bin/ansible-playbook --syntax-check -i /opt/ansible/inventory/Rapid7_Sensors.yml --vault-password-file /opt/ansible/secrets/vault_password_Sensors.txt "$pb"; done )


# ---------- NOT for this host. Run on EACH SENSOR as root (Step 22): ----------
# /usr/bin/echo 'ansibleuser_mgt ALL=(ALL:ALL) ALL' > /root/ansibleuser_mgt.sudoers
# /usr/sbin/visudo -cf /root/ansibleuser_mgt.sudoers && /usr/bin/install -o root -g root -m 0440 /root/ansibleuser_mgt.sudoers /etc/sudoers.d/ansibleuser_mgt && /usr/bin/rm /root/ansibleuser_mgt.sudoers



