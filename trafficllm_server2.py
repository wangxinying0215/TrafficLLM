from transformers import AutoModel, AutoTokenizer, AutoConfig
import streamlit as st
import torch
import json
import os

os.environ["CUDA_VISIBLE_DEVICES"] = '4'

with open("config.json", "r", encoding="utf-8") as fin:
    config = json.load(fin)

st.set_page_config(
    page_title="TrafficLLM Demo",
    page_icon=":robot:",
    layout='wide'
)


# 在trafficllm_server2.py中，找到load_model函数，修改为：
def load_model(model, ptuning_path):
    # 调试信息
    import torch

    # 修复：在打印前定义device变量
    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"当前设备: {device}")

    if ptuning_path is not None:
        # 检测设备（这里使用torch.device对象）
        device_obj = torch.device(device)

        # 加载权重文件路径
        weight_path = os.path.join(ptuning_path, "pytorch_model.bin")

        # 加载权重，使用正确的map_location
        prefix_state_dict = torch.load(
            weight_path,
            map_location=device_obj
        )

        new_prefix_state_dict = {}
        for k, v in prefix_state_dict.items():
            if k.startswith("transformer.prefix_encoder."):
                new_prefix_state_dict[k[len("transformer.prefix_encoder."):]] = v

        if new_prefix_state_dict:
            model.transformer.prefix_encoder.load_state_dict(new_prefix_state_dict)

        # 将模型移动到相应设备
        if device == "cuda":
            model = model.half().cuda()
            model.transformer.prefix_encoder.float()
        else:
            model = model.float().cpu()

    return model


def preprompt(task, traffic_data):
    """Preprompts in LLMs for downstream traffic pattern learning"""
    prepromt_set = {
        "MTD": "Given the following traffic data <packet> that contains protocol fields, traffic features, and "
               "payloads. Please conduct the ENCRYPTED MALWARE DETECTION TASK to determine which application "
               "category the encrypted beign or malicious traffic belongs to. The categories include 'BitTorrent, "
               "FTP, Facetime, Gmail, MySQL, Outlook, SMB, Skype, Weibo, WorldOfWarcraft,Cridex, Geodo, Htbot, Miuref, "
               "Neris, Nsis-ay, Shifu, Tinba, Virut, Zeus'.\n",
        "BND": "Given the following traffic data <packet> that contains protocol fields, traffic features, "
               "and payloads. Please conduct the BOTNET DETECTION TASK to determine which type of network the "
               "traffic belongs to. The categories include 'IRC, Neris, RBot, Virut, normal'.\n",
        "WAD": "Classify the given HTTP request into normal and abnormal categories. Each HTTP request will consist "
               "of three parts: method, URL, and body, presented in JSON format. If a web attack is detected in an "
               "HTTP request, please output an 'exception'. Only output 'abnormal' or 'normal', no additional output "
               "is required. The given HTTP request is as follows:\n",
        "AAD": "Classify the given HTTP request into normal and abnormal categories. Each HTTP request will consist "
               "of three parts: method, URL, and body, presented in JSON format. If a web attack is detected in an "
               "HTTP request, please output an 'exception'. Only output 'abnormal' or 'normal', no additional output "
               "is required. The given HTTP request is as follows:\n",
        "EVD": "Given the following traffic data <packet> that contains protocol fields, traffic features, "
               "and payloads. Please conduct the encrypted VPN detection task to determine which behavior or "
               "application category the VPN encrypted traffic belongs to. The categories include 'aim, bittorrent, "
               "email, facebook, ftps, hangout, icq, netflix, sftp, skype, spotify, vimeo, voipbuster, youtube'.\n",
        "TBD": "Given the following traffic data <packet> that contains protocol fields, traffic features, and "
               "payloads. Please conduct the TOR BEHAVIOR DETECTION TASK to determine which behavior or application "
               "category the traffic belongs to under the Tor network. The categories include 'audio, browsing, chat, "
               "file, mail, p2p, video, voip'.\n"
    }

    prompt = prepromt_set[task] + traffic_data

    return prompt


def load_pcap(pcap_file):
    """使用scapy解析PCAP文件，不依赖tshark"""
    try:
        from scapy.all import rdpcap

        print(f"使用scapy解析PCAP文件: {pcap_file}")

        # 读取PCAP文件
        packets = rdpcap(pcap_file)

        if len(packets) == 0:
            return "PCAP文件为空或无法读取"

        print(f"成功读取 {len(packets)} 个数据包")

        # 处理第一个数据包
        pkt = packets[0]

        # 提取基本信息
        info_parts = []

        # 以太网层
        if pkt.haslayer('Ether'):
            info_parts.append(f"src_mac: {pkt['Ether'].src}")
            info_parts.append(f"dst_mac: {pkt['Ether'].dst}")

        # IP层
        if pkt.haslayer('IP'):
            info_parts.append(f"src_ip: {pkt['IP'].src}")
            info_parts.append(f"dst_ip: {pkt['IP'].dst}")
            info_parts.append(f"protocol: {pkt['IP'].proto}")
            info_parts.append(f"ttl: {pkt['IP'].ttl}")

        # TCP层
        if pkt.haslayer('TCP'):
            info_parts.append(f"src_port: {pkt['TCP'].sport}")
            info_parts.append(f"dst_port: {pkt['TCP'].dport}")
            info_parts.append(f"tcp_flags: {pkt['TCP'].flags}")

        # UDP层
        if pkt.haslayer('UDP'):
            info_parts.append(f"src_port: {pkt['UDP'].sport}")
            info_parts.append(f"dst_port: {pkt['UDP'].dport}")

        # 载荷
        if pkt.haslayer('Raw'):
            payload = pkt['Raw'].load
            payload_hex = payload.hex()[:50]  # 只取前50个字符
            info_parts.append(f"payload_hex: {payload_hex}...")

        if info_parts:
            result = ", ".join(info_parts)
            print(f"解析结果: {result}")
            return result
        else:
            return "无法解析数据包结构"

    except Exception as e:
        print(f"scapy解析错误: {e}")
        return f"解析错误: {str(e)}"


def dual_stage_inference(human_instruction, traffic_data, model):

    # Stage 1: task understanding
    ptuning_path = os.path.join(config["peft_path"], config["peft_set"]["NLP"])
    model_nlp = load_model(model, ptuning_path)

    model_nlp = model_nlp.eval()

    task_response, history = model_nlp.chat(tokenizer, human_instruction, history=[])
    print("Downstream task: " + task_response)

    # Stage 2: task-specific traffic learning
    task = config["tasks"][task_response]
    ptuning_path = os.path.join(config["peft_path"], config["peft_set"][task])
    model_downstream = load_model(model, ptuning_path)

    model_downstream = model_downstream.eval()

    traffic_prompt = preprompt(task, traffic_data)
    final_response, history = model_downstream.chat(tokenizer, traffic_prompt, history=[],
                                                    max_length=max_length, top_p=top_p, temperature=temperature)
    print("Predicted result: " + final_response)

    return task_response, final_response


@st.cache_resource
def get_model():
    tokenizer = AutoTokenizer.from_pretrained(config["model_path"], trust_remote_code=True)
    model_config = AutoConfig.from_pretrained(config["model_path"], trust_remote_code=True, pre_seq_len=128)
    model = AutoModel.from_pretrained(config["model_path"], config=model_config, trust_remote_code=True)

    return tokenizer, model


tokenizer, model = get_model()


st.title("Chat with TrafficLLM")

max_length = st.sidebar.slider(
    'max_length', 0, 32768, 8192, step=1
)
top_p = st.sidebar.slider(
    'top_p', 0.0, 1.0, 0.8, step=0.01
)
temperature = st.sidebar.slider(
    'temperature', 0.0, 1.0, 0.8, step=0.01
)

if 'history' not in st.session_state:
    st.session_state.history = []

if 'past_key_values' not in st.session_state:
    st.session_state.past_key_values = None

for i, (query, response) in enumerate(st.session_state.history):
    with st.chat_message(name="user", avatar="user"):
        st.markdown(query)
    with st.chat_message(name="assistant", avatar="assistant"):
        st.markdown(response)
with st.chat_message(name="user", avatar="user"):
    input_placeholder = st.empty()
with st.chat_message(name="assistant", avatar="assistant"):
    message_placeholder = st.empty()

human_instruction = st.text_area(label="User Instruction",
                           height=100,
                           placeholder="Please enter your instruction to describe which "
                                       "traffic analysis task to conduct here.")

# traffic_data = st.text_area(label="Traffic Data",
#                            height=200,
#                            placeholder="Please enter the traffic features extracted from TrafficLLM's preprocessing "
#                                        "codes here. Start with <packet> indicator except for WAD and AAD tasks.")

traffic_data = ""

uploaded_file = st.file_uploader("Please upload the PCAP file.", type=None)

if uploaded_file is not None:

    save_path = f"./test.pcap"

    progress_bar = st.progress(0)

    chunk_size = 1024 * 1024
    bytes_written = 0

    with open(save_path, "wb") as f:
        while True:
            file_chunk = uploaded_file.read(chunk_size)
            if not file_chunk:
                break

            f.write(file_chunk)
            bytes_written += len(file_chunk)

            progress_percent = bytes_written / uploaded_file.size
            progress_bar.progress(progress_percent)

    traffic_data = load_pcap(save_path)

    st.success(f"The PCAP file has been uploaded.")

button = st.button("Submit", key="predict")

if button:

    input_placeholder.markdown("**Human instruction:** %s **Traffic data:** %s."
                               % (human_instruction if human_instruction != "" else "None.",
                                  traffic_data if traffic_data != "" else "None"))

    print("Human instruction: " + human_instruction)
    print("Traffic data: " + traffic_data)

    if human_instruction == "":
        message_placeholder.markdown("`User Instruction` cannot be empty. Please input your instruction.")

    if traffic_data == "":
        message_placeholder.markdown("`Traffic Data` cannot be empty. Please input the traffic data.")

    if human_instruction == "" and traffic_data == "":
        message_placeholder.markdown("`User Instruction` and `Traffic Data` cannot be empty. Please input your instruction and traffic data.")

    if human_instruction != "" and traffic_data != "":

        task_response, final_response = dual_stage_inference(human_instruction, traffic_data, model)
        message_placeholder.markdown("**Downstream task:** %s. **Predicted result:** %s." % (task_response, final_response))
