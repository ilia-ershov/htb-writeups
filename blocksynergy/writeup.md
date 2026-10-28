# HTB BlockSynergy — full writeup

Target: 10.129.246.255
Result: user and root flags recovered.

- User: 7ec67d17feddd381fdd5c89159a4f18c
- Root: 3c0d3e04887976080db9127e14fbb096

I cross-checked public writeup summaries, which matched the live root path; the steps and failed attempts below are from my own session. The initial web chain is also consistent with the public BlockSynergy writeup (https://1337sheets.com/hack-the-box-htb-blocksynergy-writeup-insane-weekly-august-29th-2026/); a public HavocSec summary (https://www.havocsec.dev/tags/web-security/) describes the TOCTOU and .diag portion.

## 1. Recon and web foothold

The exposed services were SSH on port 22 and a Werkzeug Flask app on port 8080. A local service on port 38293 returned a generic 404 and did not help.

The web path used the app’s wallet and VIP features:

1. The public blockchain API exposed transaction history. The wallet loader accepted the private and public key independently, so I loaded a wallet with a fresh private key and a high-balance public key from the chain.
2. VIP access exposed a node tester that fetched registered URLs. Its internal-address filter accepted 0.0.0.0, which reached the local-only admin panel from the server.
3. The admin ping handler had a URL parsing versus shell parsing mismatch. Simple sleep payloads confirmed command injection. Payloads containing a second URL failed; encoding the command and placing it in the URL user-info portion worked, giving a shell as walter.

I did not keep the exact encoded URL from the initial shell, so I am not reproducing a guessed value as the literal command used.

The user flag was read from /home/walter/user.txt.

## 2. Walter to Hank

The next step used the smart-contract debug logging feature on local port 5000. Its path handling allowed a log write to traverse into Hank’s SSH authorized_keys. I generated an SSH key locally, wrote its public key through that path traversal, and connected as Hank.

The key used for the session was /tmp/htb_hank_key. Hank was in the developers group, which could write to /opt/staging and /var/restore_work.

## 3. Root backup and restore setup

I found the root backup activity by watching processes and logs. The backup ran every five minutes and sent _opt_staging.tar.gz to an FTP server using:

- Username: ftpuser
- Password: KTkJSAjuDjSOocAYLgYa
- Remote directory: upload

The restore service ran as root:

/bin/bash /opt/backup/restore_daemon.sh

It downloaded the archive to:

/var/restore_work/_opt_staging.tar.gz

The directory was root:developers with mode 1775. The root restore log showed checksum verification followed by extraction.

I ran a fake FTP server as Hank on 127.0.0.1:15432, with /tmp/fake_ftp_root as its backing directory. That let me capture the root backup archive and serve it back to the restore daemon.

## 4. Restore trigger and checksum

At first, I guessed at many possible trigger and checksum marker filenames in /var/restore_work, /opt/staging, and /tmp. That was noisy and misleading. The actual trigger was creating:

/opt/staging/restore

with restore as its contents.

The expected hash marker that worked was /var/restore_work/restore. I set it to the SHA-256 of the benign archive:

hash=$(sha256sum /tmp/fake_ftp_root/upload/_opt_staging.tar.gz | cut -d' ' -f1)
printf '%s\n' "$hash" > /var/restore_work/restore

I also set .sha256 to that hash during the successful attempts.

This confirmed the restore path, but putting a malicious archive on the FTP server and setting its hash was not the final exploit. The intended route was to serve a benign archive during the checksum step, then replace the local archive before extraction.

## 5. TOCTOU race to root

The daemon’s temporary file was in a sticky directory. My first inotify watcher tried to replace /var/restore_work/_opt_staging.tar.gz after the checksum read, but the downloaded file was root-owned. The watcher got PermissionError.

Pre-creating a regular file there also failed: the FTP transfer was reset, and the restore log reported “Backup not found on the Server.”

The workaround was to make the restore path a symlink to a Hank-owned file:

cp /tmp/fake_ftp_root/upload/_opt_staging.tar.gz \
   /home/hank/benign_staging.tar.gz

ln -s /home/hank/benign_staging.tar.gz \
   /var/restore_work/_opt_staging.tar.gz

The daemon followed the symlink and downloaded the benign archive into Hank’s file. I watched that file with inotify. On IN_CLOSE_NOWRITE—after the checksum process finished reading it—the watcher atomically replaced it with the malicious archive:

if event.name == "benign_staging.tar.gz" and event.mask & IN_CLOSE_NOWRITE:
    os.replace("/home/hank/.evil_next",
               "/home/hank/benign_staging.tar.gz")
    shutil.copyfile("/home/hank/evil_staging.tar.gz",
                    "/home/hank/.evil_next")

I built the malicious archive with one member: a copy of /bin/bash named ./opt/blocksynergy/.diag, owned by root and mode 4755. The essential tar metadata was:

info = tarfile.TarInfo("./opt/blocksynergy/.diag")
info.size = os.path.getsize("/bin/bash")
info.mode = 0o4755
info.uid = info.gid = 0
info.uname = info.gname = "root"

Then I created the restore trigger:

printf 'restore\n' > /opt/staging/restore

I also watched /proc for the root child process because attaching strace was denied. That revealed the exact extraction command:

/bin/tar xvf /var/restore_work/_opt_staging.tar.gz -C /

The race succeeded. The resulting file was:

-rwsr-xr-x 1 root root ... /opt/blocksynergy/.diag

I used it to read the root flag:

/opt/blocksynergy/.diag -p -c 'id; cat /root/root.txt'

The output showed uid=1001(hank) euid=0(root) and returned the root flag.

## Wrong turns and what they showed

- No obvious SUID or capability path: local enumeration did not reveal a usable one. Hank could not restart the restore service with systemctl; it required authentication.
- Docker was a dead end: the Docker setup was inaccessible to Hank, and I could not manage the socket.
- Port 38293 was a dead end: it returned a generic 404.
- FTP default-port mistake: I initially tried port 21; the fake FTP server was actually listening on port 15432.
- Guessed restore markers: I wrote hashes and request strings to many plausible files. The actual trigger was /opt/staging/restore.
- Direct malicious archive: I first tried adding root SSH keys, a sudoers entry, and /tmp/rootbash. That was the wrong strategy; the restore needed the benign archive to pass checksum validation before the local replacement.
- Replacing the downloaded file directly: sticky-directory permissions blocked replacing the root-owned file.
- Pre-creating a regular archive file: that caused the FTP transfer to reset.
- Tar path traversal: I tried an archive member named opt/staging/../../opt/blocksynergy/.diag. GNU tar rejected it because the member contained ... The final archive used the direct path ./opt/blocksynergy/.diag.

## Cleanup

After reading the flag, I removed the SUID .diag, stopped the fake FTP server and watcher processes, and deleted the temporary archives and markers. A final SSH check confirmed Hank access still worked and .diag and the FTP trap were gone.
