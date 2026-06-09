from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def ajustar_datos(datos_bytes, tamano_esperado):

    largo_actual = len(datos_bytes)

    if largo_actual == tamano_esperado:
        return datos_bytes

    if largo_actual < tamano_esperado:
        bytes_faltantes = tamano_esperado - largo_actual
        relleno_aleatorio = get_random_bytes(bytes_faltantes)
        return datos_bytes + relleno_aleatorio

    return datos_bytes[:tamano_esperado]


def cifrar_descifrar(nombre_algoritmo, clase_algoritmo, tamano_clave, tamano_iv, tamano_bloque):
    print(f"\n--- {nombre_algoritmo} ---")

    key_usuario = input(f"Ingrese Key para {nombre_algoritmo}: ")
    iv_usuario = input(f"Ingrese IV para {nombre_algoritmo}: ")
    texto_usuario = input("Ingrese el texto a cifrar: ")

    key_bytes = key_usuario.encode("utf-8")
    iv_bytes = iv_usuario.encode("utf-8")
    texto_bytes = texto_usuario.encode("utf-8")

    key_final = ajustar_datos(key_bytes, tamano_clave)
    iv_final = ajustar_datos(iv_bytes, tamano_iv)

    print(f"Key final (hex): {key_final.hex()}")
    print(f"IV final (hex): {iv_final.hex()}")

    if nombre_algoritmo == "3DES":
        key_final = DES3.adjust_key_parity(key_final)
        print(f"Key final con paridad 3DES (hex): {key_final.hex()}")

    cipher_encrypt = clase_algoritmo.new(key_final, clase_algoritmo.MODE_CBC, iv_final)
    texto_con_padding = pad(texto_bytes, tamano_bloque)
    texto_cifrado = cipher_encrypt.encrypt(texto_con_padding)

    print(f"Texto cifrado (hex): {texto_cifrado.hex()}")

    cipher_decrypt = clase_algoritmo.new(key_final, clase_algoritmo.MODE_CBC, iv_final)
    texto_descifrado_padding = cipher_decrypt.decrypt(texto_cifrado)
    texto_descifrado = unpad(texto_descifrado_padding, tamano_bloque)

    print(f"Texto descifrado: {texto_descifrado.decode('utf-8')}")


def main():
    cifrar_descifrar("DES", DES, 8, 8, DES.block_size)
    cifrar_descifrar("3DES", DES3, 24, 8, DES3.block_size)
    cifrar_descifrar("AES-256", AES, 32, 16, AES.block_size)


if __name__ == "__main__":
    main()