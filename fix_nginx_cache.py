with open('/etc/nginx/sites-available/wormhole-explorer', 'r') as f:
    c = f.read()

target = 'location / {\n        try_files $uri $uri/ /index.html;\n    }'
rep = 'location / {\n        try_files $uri $uri/ /index.html;\n        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;\n        add_header Pragma "no-cache" always;\n    }'

if target in c:
    c = c.replace(target, rep)
    with open('/etc/nginx/sites-available/wormhole-explorer', 'w') as f:
        f.write(c)
    print("Updated wormhole-explorer Cache-Control!")

with open('/etc/nginx/sites-available/onuros.com', 'r') as f:
    c = f.read()

target_php = 'fastcgi_pass unix:/run/php/php8.5-fpm.sock;'
rep_php = 'fastcgi_pass unix:/run/php/php8.5-fpm.sock;\n        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;\n        add_header Pragma "no-cache" always;'

if target_php in c and 'no-store' not in c:
    c = c.replace(target_php, rep_php)
    with open('/etc/nginx/sites-available/onuros.com', 'w') as f:
        f.write(c)
    print("Updated onuros.com Cache-Control!")
