# Delete local Google auth token so you can re-authorize
import os
if os.path.exists('token.json'):
    os.remove('token.json')
    print('Deleted token.json. Run the app again to re-authorize.')
else:
    print('No token.json found.')
