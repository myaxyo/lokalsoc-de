"""
Stage 2 (4-bit NF4 QLoRA SFT with Rank 32 vs Rank 64) & Stage 3 (DPO Preference Optimization)
PyTorch / Transformers / PEFT / TRL pipeline for 24GB+ NVIDIA CUDA GPUs.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def run_cuda_qlora_sft(config_path: Path, lora_rank_override: int | None = None) -> None:
    import torch
    from datasets import load_dataset
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import SFTConfig, SFTTrainer

    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    rank = lora_rank_override or cfg["lora"]["r"]
    out_dir = f"checkpoints/lokalsoc-de-7b-nf4-r{rank}"

    bnb_config = BitsAndBytesConfig(
        load_in_4bit=cfg["quantization"]["load_in_4bit"],
        bnb_4bit_quant_type=cfg["quantization"]["bnb_4bit_quant_type"],
        bnb_4bit_use_double_quant=cfg["quantization"]["bnb_4bit_use_double_quant"],
        bnb_4bit_compute_dtype=torch.bfloat16,
    )

    tokenizer = AutoTokenizer.from_pretrained(cfg["base_model"], trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model = AutoModelForCausalLM.from_pretrained(
        cfg["base_model"],
        quantization_config=bnb_config,
        device_map="auto",
        torch_dtype=torch.bfloat16,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    peft_config = LoraConfig(
        r=rank,
        lora_alpha=rank * 2,
        lora_dropout=cfg["lora"]["lora_dropout"],
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=cfg["lora"]["target_modules"],
    )
    model = get_peft_model(model, peft_config)
    model.print_trainable_parameters()

    # Prompt/completion columns: TRL trains on completion tokens only for this
    # format (former raw "messages" path relied on implicit template handling and
    # risked full-sequence loss incl. system prompt + untrusted telemetry).
    raw = load_dataset(
        "json",
        data_files={
            "train": str(PROJECT_ROOT / "data" / "mlx_sft_v2_balanced" / "train.jsonl"),
            "validation": str(PROJECT_ROOT / "data" / "mlx_sft_v2_balanced" / "valid.jsonl"),
        },
    )

    def to_prompt_completion(batch):
        prompts, completions = [], []
        for msgs in batch["messages"]:
            prompts.append(tokenizer.apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True))
            completions.append(msgs[-1]["content"] + tokenizer.eos_token)
        return {"prompt": prompts, "completion": completions}

    dataset = raw.map(to_prompt_completion, batched=True, remove_columns=raw["train"].column_names)

    sft_args = SFTConfig(
        output_dir=out_dir,
        seed=cfg["seed"],
        num_train_epochs=cfg["training"]["num_train_epochs"],
        per_device_train_batch_size=cfg["training"]["per_device_train_batch_size"],
        per_device_eval_batch_size=cfg["training"]["per_device_eval_batch_size"],
        gradient_accumulation_steps=cfg["training"]["gradient_accumulation_steps"],
        learning_rate=float(cfg["training"]["learning_rate"]),
        lr_scheduler_type=cfg["training"]["lr_scheduler_type"],
        warmup_ratio=cfg["training"]["warmup_ratio"],
        weight_decay=cfg["training"]["weight_decay"],
        max_seq_length=cfg["training"]["max_seq_length"],
        gradient_checkpointing=cfg["training"]["gradient_checkpointing"],
        optim=cfg["training"]["optim"],
        bf16=cfg["training"]["bf16"],
        logging_steps=cfg["training"]["logging_steps"],
        eval_strategy=cfg["training"]["eval_strategy"],
        eval_steps=cfg["training"]["eval_steps"],
        save_strategy=cfg["training"]["save_strategy"],
        save_steps=cfg["training"]["save_steps"],
        load_best_model_at_end=True,
        packing=False,  # never pack across investigation boundaries (label leakage)
        gradient_checkpointing_kwargs={"use_reentrant": False},
    )

    trainer = SFTTrainer(
        model=model,
        processing_class=tokenizer,
        train_dataset=dataset["train"],
        eval_dataset=dataset["validation"],
        args=sft_args,
    )
    trainer.train()
    trainer.save_model(out_dir)
    tokenizer.save_pretrained(out_dir)


def run_cuda_dpo(config_path: Path) -> None:
    import torch
    from datasets import load_dataset
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import DPOConfig, DPOTrainer

    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    tokenizer = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-7B-Instruct")
    base_model = AutoModelForCausalLM.from_pretrained(
        "Qwen/Qwen2.5-7B-Instruct",
        quantization_config=bnb_config,
        device_map="auto",
    )
    model = PeftModel.from_pretrained(base_model, cfg["sft_adapter_checkpoint"], is_trainable=True)
    ds = load_dataset("json", data_files={"train": str(PROJECT_ROOT / cfg["dataset_path"])})

    dpo_args = DPOConfig(
        output_dir=cfg["output_dir"],
        beta=cfg["dpo"]["beta"],
        loss_type=cfg["dpo"]["loss_type"],
        num_train_epochs=cfg["dpo"]["num_train_epochs"],
        per_device_train_batch_size=cfg["dpo"]["per_device_train_batch_size"],
        gradient_accumulation_steps=cfg["dpo"]["gradient_accumulation_steps"],
        learning_rate=float(cfg["dpo"]["learning_rate"]),
        max_length=cfg["dpo"]["max_length"],
        max_prompt_length=cfg["dpo"]["max_prompt_length"],
        bf16=cfg["dpo"]["bf16"],
        seed=cfg["seed"],
    )
    trainer = DPOTrainer(
        model=model,
        ref_model=None,
        args=dpo_args,
        train_dataset=ds["train"],
        processing_class=tokenizer,
    )
    trainer.train()
    trainer.save_model(cfg["output_dir"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PyTorch/PEFT/TRL 4-bit NF4 QLoRA & DPO Training Pipeline")
    parser.add_argument("--stage", choices=["sft", "dpo"], default="sft")
    parser.add_argument("--rank", type=int, choices=[32, 64], default=32)
    parser.add_argument(
        "--config",
        type=Path,
        default=PROJECT_ROOT / "configs" / "qlora_cuda_nf4.yaml",
    )
    args = parser.parse_args()
    if args.stage == "sft":
        run_cuda_qlora_sft(args.config, lora_rank_override=args.rank)
    else:
        run_cuda_dpo(PROJECT_ROOT / "configs" / "dpo_preference.yaml")
