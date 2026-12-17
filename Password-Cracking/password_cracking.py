import crypt

def crack_passwd(hashed_passwd:str, clear_pass:list):
    salt = hashed_passwd[:2]
    for paswd in clear_pass:
        hp = crypt.crypt(paswd, salt)
        if hp == hashed_passwd:
            print(f"Found {paswd} for {hashed_passwd}")
            return paswd
    
    print(f"Not found for {hashed_passwd}")
    return None

def dict_attack(hashed_passwd, dict_path):
    clear_pass = []
    with open(dict_path, "r") as f:
        while True:
            l = f.readline().strip()
            if not l:
                break
            clear_pass.append(l)
    
    return crack_passwd(hashed_passwd, clear_pass)

if __name__ == "__main__":
    hashed_pass = []
    with open("./passwd", "r") as f:
        while True:
            # username: pass: group: name: homefolder...
            l = f.readline().strip()
            if not l:
                break
            username = l.split(":")[0].strip()
            passwd = l.split(":")[1].strip()
            print(f"extracted username {username} and hashed pass {passwd}")
            hashed_pass.append({"u":username, "p":passwd})
    
    for up in hashed_pass:
        print(f"Cracking for {up['u']}")
        clear_pass = dict_attack(up["p"], "./dict.txt")
        up["c"] = clear_pass
     
    print("Final Result\n",hashed_pass)

