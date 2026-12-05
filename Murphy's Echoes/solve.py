import struct
import socket

pcap = "Murphys_Echoes_8C2F726Dfe.pcap"

with open(pcap, "rb") as f:
    header = f.read(24)

    magic = header[:4]
    endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"

    extracted = {}

    while True:
        packet_header = f.read(16)
        if not packet_header:
            break

        _, _, size, _ = struct.unpack(endian + "IIII", packet_header)
        packet = f.read(size)

        if len(packet) < 34:
            continue

        # Ethernet IPv4
        if struct.unpack("!H", packet[12:14])[0] != 0x0800:
            continue

        ip = 14
        ihl = (packet[ip] & 0x0F) * 4

        protocol = packet[ip + 9]
        source = socket.inet_ntoa(packet[ip+12:ip+16])

        if protocol != 1 or source != "10.8.0.7":
            continue

        # Extract IPv4 Identification and Fragment Offset
        ident = struct.unpack("!H", packet[ip+4:ip+6])[0]
        fragment = struct.unpack("!H", packet[ip+6:ip+8])[0]

        # Select packets belonging to the covert channel
        if ident >> 8 == 0x4D:
            index = ident & 0xFF
            character = fragment & 0x1FFF
            extracted[index] = character

    flag = "".join(
        chr(extracted[i]) for i in sorted(extracted)
    )

    print("\n[+] Extracted Flag:")
    print(flag)
