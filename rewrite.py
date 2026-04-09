import re

with open('templates/index.html', 'r', encoding='utf-8') as f:
    html = f.read()

# Replace everything from <script> to </script> with <script src="/static/app.js"></script>
new_html = re.sub(r'<script>.*?</script>', '<script src="/static/app.js"></script>', html, flags=re.DOTALL)

with open('templates/index.html', 'w', encoding='utf-8') as f:
    f.write(new_html)

print("Updated templates/index.html")
