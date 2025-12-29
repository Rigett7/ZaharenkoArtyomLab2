import pyshark
import pandas as pd
from datetime import datetime
import matplotlib.pyplot as plt

pcap_file = 'dhcp.pcapng'

def extract_dhcp_artifacts(pcap_file):

    cap = pyshark.FileCapture(pcap_file, display_filter='dhcp')

    artifacts = []
    print(f"Анализ DHCP-трафика из файла: {pcap_file}")
    print("-" * 80)

    for packet in cap:
        try:
            if hasattr(packet, 'dhcp'):
                dhcp = packet.dhcp

                artifact = {
                    'timestamp': packet.sniff_time.strftime('%Y-%m-%d %H:%M:%S.%f'),
                    'message_type': getattr(dhcp, 'option_dhcp_message_type', 'UNKNOWN'),
                    'mac_address': getattr(dhcp, 'option_client_id', getattr(dhcp, 'hw_mac_addr', 'N/A')),
                }

                artifact['your_ip'] = getattr(dhcp, 'your_ip', 'N/A')
                artifact['client_ip'] = getattr(dhcp, 'ciaddr', '0.0.0.0')
                artifact['requested_ip'] = getattr(dhcp, 'option_requested_ip_address', 'N/A')

                artifact['dhcp_server'] = getattr(dhcp, 'option_dhcp_server_id', 'N/A')

                artifact['hostname'] = getattr(dhcp, 'option_hostname', 'N/A').replace('\'', '') if hasattr(dhcp, 'option_hostname') else 'N/A'

                artifact['param_list'] = getattr(dhcp, 'option_parameter_request_list', 'N/A')

                artifacts.append(artifact)

                print(f"[{artifact['timestamp']}] {artifact['message_type']:8} | "
                      f"MAC: {artifact['mac_address']:18} | "
                      f"IP: {artifact['your_ip']:15} | "
                      f"Host: {artifact['hostname']}")

        except AttributeError as e:
            continue
        except Exception as e:
            print(f"Ошибка при обработке пакета: {e}")
            continue

    cap.close()
    return artifacts

artifacts = extract_dhcp_artifacts(pcap_file)

if artifacts:
    df = pd.DataFrame(artifacts)

    csv_file = 'dhcp_analysis.csv'
    df.to_csv(csv_file, index=False, encoding='utf-8')
    print(f"\nРезультаты сохранены в файл: {csv_file}")

    print("УНИКАЛЬНЫЕ УСТРОЙСТВА В СЕТИ:")


    unique_devices = df.drop_duplicates(subset=['mac_address']).sort_values('timestamp')

    for idx, device in unique_devices.iterrows():
        print(f"MAC: {device['mac_address']} | "
              f"Hostname: {device['hostname']:20} | "
              f"First seen: {device['timestamp']}")

    print("СТАТИСТИКА ПО ТИПАМ DHCP-СООБЩЕНИЙ:")

    msg_stats = df['message_type'].value_counts()
    for msg_type, count in msg_stats.items():
        print(f"{msg_type:10}: {count} пакетов")

    df['datetime'] = pd.to_datetime(df['timestamp'])

    df['minute'] = df['datetime'].dt.floor('min')
    activity = df.groupby('minute').size()

    plt.figure(figsize=(12, 6))
    activity.plot(kind='bar', color='skyblue', edgecolor='black')
    plt.title('Активность DHCP-запросов по времени', fontsize=14, fontweight='bold')
    plt.xlabel('Время', fontsize=12)
    plt.ylabel('Количество пакетов', fontsize=12)
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    plt.savefig('dhcp_activity.png', dpi=150)
    plt.show()

    print("ВЫДАННЫЕ IP-АДРЕСА:")

    ip_leases = df[df['message_type'] == '5']
    if not ip_leases.empty:
        leases_summary = ip_leases[['timestamp', 'mac_address', 'your_ip', 'hostname']].drop_duplicates()

        print(f"{'Время':25} {'MAC-адрес':20} {'IP-адрес':15} {'Имя хоста'}")
        print("-" * 80)
        for _, lease in leases_summary.iterrows():
            print(f"{lease['timestamp']:25} {lease['mac_address']:20} {lease['your_ip']:15} {lease['hostname']}")

    print("ПОТЕНЦИАЛЬНО ПОДОЗРИТЕЛЬНАЯ АКТИВНОСТЬ:")

    no_hostname = df[df['hostname'] == 'N/A']['mac_address'].unique()
    if len(no_hostname) > 0:
        print(f"Устройства без имени хоста ({len(no_hostname)}):")
        for mac in no_hostname[:10]:
            print(f"  - {mac}")

    frequent_requests = df['mac_address'].value_counts()
    suspicious_macs = frequent_requests[frequent_requests > 10]
    if not suspicious_macs.empty:
        print(f"\nУстройства с частыми DHCP-запросами:")
        for mac, count in suspicious_macs.items():
            print(f"  - {mac}: {count} запросов")

    json_file = 'dhcp_analysis.json'
    df.to_json(json_file, orient='records', indent=2, force_ascii=False)
    print(f"\nДетализированные данные сохранены в: {json_file}")

else:
    print("В файле не найдено DHCP-трафика. Убедитесь, что файл содержит DHCP-пакеты.")