# test_pcap_parser.py
import os
import sys
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap, rdpcap
from trafficllm_server2 import load_pcap


def test_pcap_parsing():
    # 添加当前目录到路径
    sys.path.insert(0, os.getcwd())

    # 测试文件路径
    test_file = "test_valid.pcap"

    if not os.path.exists(test_file):
        print("测试文件不存在，正在创建...")
        # 创建测试PCAP
        packets = []
        for i in range(3):
            # TCP包
            packet = Ether() / IP(src="192.168.1.1", dst="10.0.0.1") / TCP(sport=1234, dport=80) / Raw(
                load="GET / HTTP/1.1")
            packets.append(packet)

            # UDP包
            packet = Ether() / IP(src="192.168.1.2", dst="8.8.8.8") / UDP(sport=54321, dport=53) / Raw(load="DNS Query")
            packets.append(packet)

        wrpcap(test_file, packets)
        print(f"创建测试文件: {test_file} ({len(packets)} 个数据包)")

    # 测试解析
    print(f"\n测试解析: {test_file}")
    result = load_pcap(test_file)

    print(f"\n解析结果:")
    print(result)

    # 验证结果
    if result and "错误" not in result:
        print("\n✅ PCAP解析成功!")
        return True
    else:
        print("\n❌ PCAP解析失败")
        return False


if __name__ == "__main__":
    success = test_pcap_parsing()
    sys.exit(0 if success else 1)