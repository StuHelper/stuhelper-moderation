---
type: spec
status: Accepted
updated: 2026-12-02
---

# 审核事件契约

事件采用 CloudEvents 1.0，source 为 moderation，subject 为 task/<任务 ID>，type 带 .v1 主版本。决定 ID 在决定事务内确定。结果 ID 由决定 ID 与终态修订确定，同一结果重复投递沿用原 ID。data.revision 为任务修订号。

moderation.decided.v1 与决定同事务写入，表示决定已保存。moderation.result.v1 与终态 applied/failed 同事务写入。dismiss 在决定事务中按严格递增的任务修订号依次写入 decided.v1 与 result.v1；其他动作在内容模块确认执行后产生结果。

资料发布以文件交付终态生成 `moderation.result.v1`。提案撤回写入 `moderation.withdrawn.v1`，同一提案重放沿用原任务和撤回事件。撤回只产生审计，通知消费者仍只处理决定结果。

结果 data 包含 task_id、owner（申请人）、content_owner、object_id、content_kind、request_kind、action、state、revision、decision_id。事件不含举报证据、正文、身份原值或管理员账号。

若资料模块提供了申请回执 ID，事件包含 `resource_receipt_id`。该引用仅供受信的事件消费者使用。合并新证据时沿用初始回执的 ID。

资料提案驳回使用 `reject`，已发布内容下架使用 `hide`。`dismiss` 结束任务，内容状态保留原值。举报与资料下架申请通过 request_kind=report/delete_request 区分，侵权投诉与教师主页投诉的任务类型沿用 report。

教师主页目标的 content_kind 为 teacher_homepage，object_id 为 teacher-homepage: 加目录规范 ID。结果通知以举报回执为目标。

所有 outbox 写入在同一事务执行 pg_notify('moderation_outbox', '')。通知仅用于唤醒，数据以 outbox 为准。回滚不产生事件或通知。

Go OutboxReader 提供 PendingOutbox(ctx, limit, excludeSubjects) 与 ConfirmOutbox(ctx, id)。limit 为 1–100，按 subject、revision、ID 排序，查询 sent_at IS NULL 部分索引。确认仅在消费者事务成功后调用，重复确认成功，未知 ID 返回 not_found。

relay 启动、重连和每 60 秒兜底读取未发送事件，收到通知立即排空积压。相同 source/subject 串行处理，失败阻止后续修订超前。5 秒指数退避至 1 小时，24 小时后转人工处理，重试保留原 ID。

Backend 启用审核、站内通知和事件中继时，将审核 outbox 接入中继。通知消费者只处理 `moderation.result.v1`，根据终态和接收人生成通知。消费者在本地事务写入 inbox，以 source/ID 去重，并忽略不高于已处理修订的事件。

Backend 在隔离 PostgreSQL 上验证启动和重连补读、提交后通知、回滚及丢失确认后的重放。重放沿用原事件 ID，已写入的通知只保留一份。[宿主组合测试](https://github.com/StuHelper/stuhelper-backend/blob/058201f8ea12eca86beab90e0c4f424f38c4fa2f/internal/relayapp/relay_test.go)

CM-16：事务回滚没有通知和 outbox，提交后收到通知；未监听期间的积压可补读；批量上限 100；重复读取保持封套及 ID，重复确认幂等，旧决定不产生新结果。

excludeSubjects 最多包含 1000 个 subject，超限返回 invalid_input。nil 和空列表均不排除主题。查询在 LIMIT 前排除退避或人工处理中的主题，使后续其他主题可以继续投递；同一主题仍按数值修订和 ID 升序读取。读取继续使用未确认事件的部分索引。

CM-18：排除队头主题后返回其他主题，同主题排序保持不变；空列表不排除，超过 1000 项拒绝；在已确认历史与待发送积压混合数据上用 EXPLAIN ANALYZE 验证实际读取 SQL 使用部分索引。
