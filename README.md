# aptforensic-lab

Mô hình đồ chơi **exact (Fraction, thư viện chuẩn thuần)** về tái dựng pháp chứng APT khi kẻ tấn công xoá log: thang kiến thức *xoá ngẫu nhiên < xoá dấu vết của mình < xoá theo giá trị < white-box theo phương pháp*, và chất lượng tái dựng ở ba mức hạt — timeline (sự kiện), technique, tactic — kèm thứ tự sự kiện, độ nguyên chuỗi nhân quả và sửa khoảng trống (gap repair).

Lấy cảm hứng từ abstract arXiv:2612.38725, *"Techniques Outlast Timelines: How Attacker Knowledge Shapes the Resilience of APT Forensic Reconstruction"* (Mohammad Abdul Rehman, Muhammad Saqib, Abbas Anwar, nộp 23/12/2026). **Chỉ đọc abstract**: lab này không tái lập dataset Windows-APT 2025, ba phương pháp gốc hay số đo gốc (51 episode; khoảng cách giữ lại technique/tactic so timeline 0,32–0,44 ở mất mát 20%; xếp hạng giá trị chỉ thêm 3–4 điểm AURC; tối ưu white-box làm phương pháp rule/graph mất ~15–19 điểm, classifier học máy gần như không đổi nhưng tác giả không khẳng định khái quát). Mọi số dưới đây là của mô hình đồ chơi tự hình thức hoá.

## Mô hình

Một episode là dãy sự kiện; mỗi sự kiện thuộc một technique, mỗi technique thuộc một tactic, mỗi sự kiện phát `r` bản ghi (dư thừa). Log còn chứa bản ghi lành tính (benign) pha loãng. Sự kiện được khôi phục nếu còn ≥1 bản ghi; technique/tactic được bao phủ nếu còn ≥1 sự kiện con được khôi phục. Kẻ tấn công có ngân sách xoá cố định và chọn bản ghi theo mức kiến thức:

- **Random**: xoá đều khắp log (kể cả benign).
- **Own-footprint**: chỉ xoá dấu vết của mình — benign không còn che chắn.
- **Value-ranked**: xoá tối ưu, giết đơn vị rẻ nhất (ít bản ghi nhất) trước; greedy là tối ưu vì mọi đơn vị cùng giá trị, chi phí giết đúng bằng số bản ghi.
- **White-box rule**: mỗi technique chỉ lộ qua 1 bản ghi chữ ký — 1 lần xoá giết trọn 1 technique bất kể dư thừa.
- **White-box graph**: xoá sự kiện cầu nối để phân mảnh chuỗi nhân quả.
- **White-box classifier**: sự kiện bị gắn cờ nếu còn bản ghi điểm trên ngưỡng — muốn giấu phải xoá *mọi* bản ghi mạnh của nó.

Xác suất kỳ vọng tính exact bằng tổ hợp siêu hình học; census liệt kê toàn bộ tập con xoá ở ca nhỏ để chứng minh thay vì khẳng định.

## Phát hiện (mô hình đồ chơi)

- **Technique sống lâu hơn timeline vì bằng chứng gộp**: 5 technique × 4 sự kiện, r=2, 60 benign, xoá dấu vết riêng bằng 20% log → timeline còn 75,64%, technique 99,84%, tactic 99,95% (khoảng cách 24,20 điểm); ở 30% khoảng cách phình tới 48,16 điểm (44,23% vs 92,39%). Technique chỉ có 1 sự kiện thì khoảng cách đúng bằng 0 — độ bền là hệ quả của số sự kiện/technique, không phải tính chất nội tại của nhãn technique.
- **Thang kiến thức (AURC bao phủ technique, mất mát 0–50% log)**: random 0,4998 → own 0,3551 → value 0,2350 → white-box rule 0,0250. Trong đồ chơi, bước own→value tốn 0,1201 và value→white-box tốn 0,2100 — lớn hơn nhiều so với 3–4 điểm của bài báo, vì ở đây kẻ tấn công xếp hạng *hoàn hảo* và dư thừa thấp (8 bản ghi/technique). Đây là điểm khác biệt cần nhớ: giá trị của xếp hạng phụ thuộc độ hoàn hảo của xếp hạng và mức dư thừa, không phải hằng số.
- **Chữ ký là nút cổ chai**: giảm một nửa timeline (20 sự kiện r=2) cần 20 lần xoá, giảm một nửa technique (4 sự kiện × r=2) cần 24, nhưng giảm một nửa số chữ ký rule chỉ cần 3. White-box thắng không phải vì xoá nhiều hơn mà vì biết bản ghi nào là duy nhất không thay thế được.
- **Xếp hạng giá trị ăn theo độ lệch dư thừa**: ngân sách 20 lần xoá, thiệt hại thêm so với xoá dấu vết ngẫu nhiên là 26,67 điểm khi r đều =3, nhưng 43,19 điểm khi phân phối lệch 1×10+5×10 và 50,00 điểm khi 1×15+9×5. Sự kiện r=1 là mục tiêu rẻ; làm phẳng dư thừa (mọi sự kiện cùng r) tự nó đã là phòng thủ chống xếp hạng.
- **Benign chỉ che được xoá ngẫu nhiên**: cùng ngân sách 20, timeline random 75,64% → 93,99% → 99,05% → 99,92% khi benign 0 → 40 → 160 → 640; own-footprint giữ nguyên 75,64% mọi mức. Log càng nhiều nhiễu lành tính, đánh giá "mất mát ngẫu nhiên" càng lạc quan giả tạo so với kẻ tấn công biết dấu vết của mình.
- **Dư thừa có lãi suất giảm dần**: 60 bản ghi tấn công, xoá 30, giữ lại sự kiện: r=1: 50,00%, r=2: 75,42%, r=3: 88,14%, r=4: 94,38%, r=6: 98,81%, r=10: 99,96%.
- **Xoá không bao giờ đảo thứ tự**: census toàn bộ tập con xoá (6 sự kiện, r=2, xoá 2/4/6/8 → 66/495/924/495 tập con) cho đúng 0 nghịch đảo thứ tự mọi ca, và trung bình khôi phục khớp công thức đóng. Muốn sai thứ tự phải *sửa* timestamp: hoán đổi 3 cặp kề trong 10 sự kiện tạo đúng 3/45 nghịch đảo. Cái mất khi xoá là sự kiện, không phải thứ tự — khớp định tính với abstract.
- **Chuỗi nhân quả vỡ nhanh hơn timeline**: xoá cầu nối rải đều trên 41 sự kiện: xoá 4 → 5 đoạn, đoạn dài nhất còn 19,51%, cặp kề giữ được 80%; xoá 13 → 14 đoạn, đoạn dài nhất 4,88%. Cặp kề kỳ vọng dưới xoá ngẫu nhiên cũng tụt dưới timeline (xoá 30: timeline 75,42%, cặp kề 56,47%).
- **Gap repair mua lại một phần timeline**: sửa khoảng trống đơn lẻ bị kẹp hai đầu nâng kỳ vọng khôi phục từ 75,42% lên 87,04% ở xoá 30 (random), nhưng không sửa được đầu/cuối chuỗi và khoảng trống dài >1 — và trong thực tế còn rủi ro bịa sự kiện mà đồ chơi này chưa tính giá.
- **Classifier đắt để giấu khi nhiều bản ghi mạnh**: 20 sự kiện có 1/2/4/8 bản ghi trên ngưỡng (mỗi nhóm 5): xoá white-box 5 → còn gắn cờ 75%, 15 → 50%, 35 → 25%, cần trọn 75 lần xoá mới giấu hết. Chi phí giấu = số bản ghi mạnh, nên phân phối điểm (không chỉ độ chính xác nền) quyết định độ bền white-box.

## Chạy

```bash
PYTHONPATH=. python3 -m unittest discover -s tests   # 22 test
PYTHONPATH=. python3 benchmarks/bench.py             # 10 bảng benchmark
```

## Giới hạn

Đồ chơi cố ý đơn giản: mọi sự kiện cùng giá trị, dư thừa đồng nhất trong từng ca, kẻ tấn công xếp hạng/white-box hoàn hảo, không sửa timestamp (chỉ đối chiếu), không giết agent/chặn thu thập, gap repair không tính giá bịa sự kiện, classifier rút gọn thành ngưỡng điểm. Số đo không so trực tiếp được với bài báo gốc; giá trị của lab là tách cơ chế (gộp bằng chứng, pha loãng benign, nút cổ chai chữ ký, độ lệch dư thừa) thành công thức exact kiểm chứng được.

## English summary

Exact rational toy model of APT forensic reconstruction under attacker-controlled log deletion, inspired by the abstract of arXiv:2612.38725 (abstract only; no reproduction of its dataset or measurements). An episode of events (grouped into techniques and tactics, each event emitting r records, diluted by benign records) is attacked under a deletion budget along a knowledge ladder: random, own-footprint, value-ranked, and method-specific white-box (rule signature, graph bridges, classifier strong records). Findings: technique coverage outlasts timelines purely through evidence pooling (gap 24.2 points at 20% log loss, 48.2 at 30%, exactly 0 for single-event techniques); benign dilution shields only random loss; value ranking gains grow with redundancy skew; rule signatures are a bottleneck (halving them costs 3 deletions vs 24 for techniques); pure deletion never inverts event order (exhaustive census, 0 inversions); causal chains fragment faster than timelines; gap repair recovers part of the timeline but not chain ends. Pure standard library, 22 tests, 10 benchmark tables.
