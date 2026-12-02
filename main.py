def dec_to_bin(num, bits):
    return bin(num)[2:].zfill(bits)


def apply_twos_complement(bin_num, bits):
    reverse_binary = ''.join(('1' if bit == '0' else '0' for bit in bin_num))
    reverse_decimal = int(reverse_binary, 2) + 1
    return dec_to_bin(reverse_decimal, bits)

try:
    decimal_input = int(input("Enter a decimal number: "))
    bit_size = int(input("Enter the amount of bits: "))

    binary = dec_to_bin(decimal_input, bit_size)
    negative_binary = apply_twos_complement(binary, bit_size)
    print(f"Result: {negative_binary}")
except Exception as e:
    print(e)