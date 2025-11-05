from Crypto.Cipher import DES, AES, DES3
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64

def ajustar_clave(clave_ingresada, tamaño_requerido):
    clave_bytes = clave_ingresada.encode('utf-8')
    
    if len(clave_bytes) < tamaño_requerido:
        # aca se rellenan los datos restants
        bytes_faltantes = tamaño_requerido - len(clave_bytes)
        clave_bytes += get_random_bytes(bytes_faltantes)
    elif len(clave_bytes) > tamaño_requerido:
        clave_bytes = clave_bytes[:tamaño_requerido]
    
    return clave_bytes

def ajustar_iv(iv_ingresado, tamaño_requerido):
    iv_bytes = iv_ingresado.encode('utf-8')
    
    if len(iv_bytes) < tamaño_requerido:
        # aca se rellenan los datos restants
        bytes_faltantes = tamaño_requerido - len(iv_bytes)
        iv_bytes += get_random_bytes(bytes_faltantes)
    elif len(iv_bytes) > tamaño_requerido:
        iv_bytes = iv_bytes[:tamaño_requerido]
    
    return iv_bytes

def cifrar_descifrar_des(texto, clave, iv):
    clave_ajustada = ajustar_clave(clave, 8)
    iv_bytes = ajustar_iv(iv, 8)

    print(f"IV final: {iv_bytes.decode('latin-1')}")
    print(f"clave final: {clave_ajustada.decode('latin-1')}")
    
    # cifrando
    cipher = DES.new(clave_ajustada, DES.MODE_CBC, iv_bytes)
    texto_cifrado = cipher.encrypt(pad(texto.encode('utf-8'), 8))
    
    # acá descifrando
    cipher = DES.new(clave_ajustada, DES.MODE_CBC, iv_bytes)
    texto_descifrado = unpad(cipher.decrypt(texto_cifrado), 8)
    
    return texto_cifrado, texto_descifrado

def cifrar_descifrar_aes(texto, clave, iv):
    clave_ajustada = ajustar_clave(clave, 32)
    iv_bytes = ajustar_iv(iv, 16)
    
    print(f"IV final: {iv_bytes.decode('latin-1')}")
    print(f"clave final: {clave_ajustada.decode('latin-1')}")
    
    # cifrando
    cipher = AES.new(clave_ajustada, AES.MODE_CBC, iv_bytes)
    texto_cifrado = cipher.encrypt(pad(texto.encode('utf-8'), 16))
    
    # acá descifrando
    cipher = AES.new(clave_ajustada, AES.MODE_CBC, iv_bytes)
    texto_descifrado = unpad(cipher.decrypt(texto_cifrado), 16)
    
    return texto_cifrado, texto_descifrado

def cifrar_descifrar_3des(texto, clave, iv):
    clave_ajustada = ajustar_clave(clave, 24)
    iv_bytes = ajustar_iv(iv, 8)

    print(f"IV final: {iv_bytes.decode('latin-1')}")
    print(f"clave final: {clave_ajustada.decode('latin-1')}")

    # cifrando
    cipher = DES3.new(clave_ajustada, DES3.MODE_CBC, iv_bytes)
    texto_cifrado = cipher.encrypt(pad(texto.encode('utf-8'), 8))

    # acá descifrando
    cipher = DES3.new(clave_ajustada, DES3.MODE_CBC, iv_bytes)
    texto_descifrado = unpad(cipher.decrypt(texto_cifrado), 8)

    return texto_cifrado, texto_descifrado

def main():
    texto = input("texto a cifrar: ")
    
    print("\n---------DES")
    clave_des = input("clave para DES: ")
    iv_des = input("IV para DES: ")

    print("\n---------AES-256")
    clave_aes = input("clave para AES-256: ")
    iv_aes = input("IV para AES-256: ")

    print("\n---------3DES")
    clave_3des = input("clave para 3DES: ")
    iv_3des = input("IV para 3DES: ")
    
    # DES
    print("DES:")
    cifrado_des, descifrado_des = cifrar_descifrar_des(texto, clave_des, iv_des)
    print(f"Texto cifrado en base64: {base64.b64encode(cifrado_des).decode()}")
    print(f"Texto descifrado: {descifrado_des.decode('utf-8')}")
    
    # aes-256
    print("aes-256:")
    cifrado_aes, descifrado_aes = cifrar_descifrar_aes(texto, clave_aes, iv_aes)
    print(f"Texto cifrado en base64: {base64.b64encode(cifrado_aes).decode()}")
    print(f"Texto descifrado: {descifrado_aes.decode('utf-8')}")
    
    # 3DES
    print("3DES:")
    cifrado_3des, descifrado_3des = cifrar_descifrar_3des(texto, clave_3des, iv_3des)
    print(f"Texto cifrado en base64: {base64.b64encode(cifrado_3des).decode()}")
    print(f"Texto descifrado: {descifrado_3des.decode('utf-8')}")

if __name__ == "__main__":
    main()